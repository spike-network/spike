use super::super::authorization_receipts::{
    EditorTailscaleCopySavePreview, EditorTailscaleFileReceipt, EditorTailscaleRestoreReceipt,
    EditorTailscaleSavePreview, EditorTailscaleSaveRejection, ProductionSavePlan,
};
use super::super::{DraftControl, EditorDraftBuildGraph, EditorDraftConfiguration};
use super::EditorTailscaleAuthorizationSession;
use crate::runtime::RuntimeDirectories;
use crate::runtime::outbound::tailscale::publication::registration::{
    PreparedIdentityBinding, PreviousSelectionHandoff,
};
use crate::runtime::snapshot::RuntimeSnapshot;
use anyhow::{Result, anyhow, ensure};
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(super) struct ProductionCandidate {
    graph: EditorDraftBuildGraph,
    save_plan: ProductionSavePlan,
    stores: Arc<crate::runtime::snapshot::RuntimeStores>,
    original_stores: Arc<crate::runtime::snapshot::RuntimeStores>,
    intent: String,
    previous_selection: PreviousSelectionHandoff,
}

impl ProductionCandidate {
    pub(super) fn graph(&self) -> &EditorDraftBuildGraph {
        &self.graph
    }

    pub(super) fn graph_mut(&mut self) -> &mut EditorDraftBuildGraph {
        &mut self.graph
    }

    pub(super) fn save_plan(&self) -> &ProductionSavePlan {
        &self.save_plan
    }

    pub(super) fn previous_selection(&self) -> &PreviousSelectionHandoff {
        &self.previous_selection
    }

    pub(super) fn into_activation_parts(
        mut self,
    ) -> (
        Arc<RuntimeSnapshot>,
        Arc<crate::runtime::snapshot::RuntimeStores>,
    ) {
        let snapshot = self.graph.0.take().expect("unique graph transfer");
        (snapshot, self.stores)
    }
}

pub(super) async fn verify_ordinary_publishing_sources(
    publication_id: &str,
    candidate: &EditorTailscaleFileReceipt,
    restore: &EditorTailscaleRestoreReceipt,
) -> Result<()> {
    ensure!(
        candidate.publication_id() == publication_id
            && restore.publication_id() == candidate.publication_id()
            && candidate.preview().id == restore.preview().id,
        "File publication receipts changed"
    );
    for _ in 0..=candidate.preview().plan().documents.len() {
        let before = candidate
            .files()
            .progress_count(candidate.preview().plan())?;
        let verified = async {
            restore
                .files()
                .verify_staging_only(candidate.preview().plan())?;
            let complete = candidate
                .files()
                .verify_progress(candidate.preview().plan())?;
            crate::section::preview::verify_editor_proxy_keystore_publication_dependencies(
                candidate.preview().plan(),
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
                .files()
                .verify_staging_only(candidate.preview().plan())?;
            ensure!(
                candidate
                    .files()
                    .verify_progress(candidate.preview().plan())?
                    == complete,
                "File publication changed during verification"
            );
            Ok(())
        }
        .await;
        let after = candidate
            .files()
            .progress_count(candidate.preview().plan())?;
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

pub(super) async fn verify_until(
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

impl EditorTailscaleAuthorizationSession {
    pub(super) fn candidate_profile_path(&self) -> Result<&Path> {
        if let Some(preview) = self.copy_save_preview.as_ref() {
            return Ok(preview.plan().profile_path());
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        Ok(&preview.plan().profile_path)
    }

    pub(super) fn matches_candidate_profile(
        &self,
        profile: &crate::profile::Profile,
    ) -> Result<bool> {
        if let Some(preview) = self.copy_save_preview.as_ref() {
            return preview.plan().matches_candidate_profile(profile);
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        let namespace = preview
            .namespace()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        Ok(serde_json::to_value(profile)? == serde_json::to_value(&namespace.profile)?)
    }

    async fn load_candidate_production_snapshot(
        &self,
        revision: u64,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        identity: &PreparedIdentityBinding,
    ) -> Result<Arc<RuntimeSnapshot>> {
        if let Some(preview) = self.copy_save_preview.as_ref() {
            return preview
                .plan()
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
            .namespace()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        crate::runtime::snapshot::load_publication_runtime_snapshot(
            &preview.plan().profile_path,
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
        draft: &EditorDraftConfiguration,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        identity: &PreparedIdentityBinding,
    ) -> Result<Arc<RuntimeSnapshot>> {
        let revision = draft.inputs.runtime_revision();
        if let Some(preview) = self.copy_save_preview.as_ref() {
            return preview
                .plan()
                .load_editor_publication_snapshot(
                    revision,
                    stores,
                    directories,
                    options,
                    &draft.physical,
                    identity,
                )
                .await;
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        let namespace = preview
            .namespace()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        crate::runtime::snapshot::load_editor_publication_snapshot(
            &preview.plan().profile_path,
            revision,
            stores,
            directories,
            options,
            crate::runtime::snapshot::EditorPreview {
                physical: &draft.physical,
                namespace,
            },
            identity,
        )
        .await
    }

    pub(super) fn verify_candidate_files(&self) -> Result<()> {
        if let Some(preview) = self.copy_save_preview.as_ref() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .filter(|receipt| receipt.preview_id() == preview.id)
                .ok_or_else(|| anyhow!("Candidate copy file receipt missing"))?;
            return receipt.verify_published_batch();
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        self.file_receipt
            .as_ref()
            .filter(|receipt| receipt.preview().id == preview.id)
            .ok_or_else(|| anyhow!("Candidate file receipt missing"))?
            .files()
            .published_sources(preview.plan())?;
        Ok(())
    }

    pub(super) fn verify_candidate_snapshot(
        &self,
        state_root: &Path,
        candidate: &RuntimeSnapshot,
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

    pub(super) fn verify_production_candidate(&self, control: DraftControl<'_>) -> Result<()> {
        let candidate = self
            .production_candidate
            .as_ref()
            .ok_or_else(|| anyhow!("Production candidate missing"))?;
        self.verify_candidate_snapshot(
            &control.plane().editor_directories().state_dir,
            &candidate.graph,
        )?;
        candidate.previous_selection.verify()?;
        let draft = self.draft.as_ref().expect("verified draft");
        let current = control.read_editor_test_runtime_snapshot(&draft.inputs)?;
        candidate.save_plan.verify(
            &current,
            &candidate.graph,
            control.plane().editor_reload_config(),
        )?;
        let profile_path = self.candidate_profile_path()?;
        let revision = draft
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

    pub(super) async fn build_production_candidate(
        &self,
        control: DraftControl<'_>,
        previous_selection: PreviousSelectionHandoff,
        intent: &str,
    ) -> Result<ProductionCandidate> {
        let draft = self.draft.as_ref().expect("verified draft");
        let prepared_identity = self.prepared_identity.as_ref().expect("verified identity");
        let profile_path = self.candidate_profile_path()?;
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
        options.disable_skip_proxy = control.plane().editor_reload_config().disable_skip_proxy();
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
                prepared_identity,
            )
            .await
            .map_err(|error| EditorTailscaleSaveRejection::from_production_build(&error))?;
        let save_plan =
            ProductionSavePlan::new(&current, &graph, control.plane().editor_reload_config())?;
        Ok(ProductionCandidate {
            graph: EditorDraftBuildGraph(Some(graph)),
            save_plan,
            stores,
            original_stores,
            intent: intent.into(),
            previous_selection,
        })
    }

    pub(super) async fn build_candidate_editor_graph(
        &self,
        control: DraftControl<'_>,
    ) -> Result<EditorDraftBuildGraph> {
        let draft = self
            .draft
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate authorization missing"))?;
        let binding = self
            .prepared_identity
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate identity is not published"))?;
        let profile_path = self.candidate_profile_path()?;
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
                draft,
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
                binding,
            )
            .await
            .map_err(|_| anyhow!("Candidate runtime dependencies are unavailable or invalid"))?;
        let candidate = EditorDraftBuildGraph(Some(snapshot));
        candidate.engine.bind_editor_storage(storage)?;
        candidate.dns.configure_source_editor_connectors()?;
        candidate.dns.close_proxy_editor_admission()?;
        Ok(candidate)
    }

    pub(super) fn prepare_runtime_commit_intent(&mut self, revision: u64) -> Result<String> {
        use sha2::Digest as _;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Runtime commit journal missing"))?;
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
        let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(candidate_profile)?));
        if self.copy_save_preview.is_some() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .ok_or_else(|| anyhow!("Runtime commit copy files missing"))?;
            receipt.creations().prepare_runtime_commit(
                publication,
                registration,
                receipt.candidates(),
                revision,
                &digest,
            )
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = self
                .file_receipt
                .as_ref()
                .ok_or_else(|| anyhow!("Runtime commit files missing"))?
                .files();
            publication.prepare_runtime_commit(
                registration,
                preview.plan(),
                files,
                revision,
                &digest,
            )
        }
    }

    pub(super) fn exchange_registration_selection_files(
        &mut self,
        control: DraftControl<'_>,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Selection journal missing"))?;
        let registration = self
            .registration
            .as_mut()
            .ok_or_else(|| anyhow!("Selection registration missing"))?;
        let handoff = self
            .production_candidate
            .as_ref()
            .expect("verified production candidate")
            .previous_selection();
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        if self.copy_save_preview.is_some() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let plan = receipt.creations().replacement_file_plan();
            let check = || {
                runtime_check()?;
                receipt.verify_published_batch()
            };
            let exchanged = publication.exchange_registration_selection(
                registration,
                handoff,
                &plan,
                receipt.candidates(),
                &check,
            )?;
            check()?;
            Ok(exchanged)
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = self
                .file_receipt
                .as_ref()
                .expect("verified candidate files")
                .files();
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
            )
        }
    }

    pub(super) fn decide_runtime_activation_files(
        &mut self,
        control: DraftControl<'_>,
        runtime: (&Path, u64),
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let publication = self.publication.as_mut().expect("verified journal");
        let registration = self.registration.as_mut().expect("verified registration");
        let handoff = self
            .production_candidate
            .as_ref()
            .expect("verified candidate")
            .previous_selection();
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        if self.copy_save_preview.is_some() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let check = || {
                runtime_check()?;
                receipt.verify_published_batch()
            };
            receipt.creations().decide_runtime_activation(
                publication,
                registration,
                handoff,
                receipt.candidates(),
                runtime,
                &check,
            )
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = self.file_receipt.as_ref().expect("verified files").files();
            let check = || {
                runtime_check()?;
                files.published_sources(preview.plan())?;
                Ok(())
            };
            publication.decide_runtime_activation(
                registration,
                handoff,
                preview.plan(),
                files,
                runtime,
                &check,
            )
        }
    }

    pub(super) fn commit_save_only_files(
        &mut self,
        control: DraftControl<'_>,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let publication = self.publication.as_mut().expect("verified journal");
        let registration = self.registration.as_mut().expect("verified registration");
        let candidate = self
            .production_candidate
            .as_ref()
            .expect("verified production candidate");
        let ProductionSavePlan::SaveOnly {
            original_profile,
            original_revision,
            ..
        } = candidate.save_plan()
        else {
            return Err(anyhow!("Current profile requires a runtime commit"));
        };
        let original = (original_profile.as_path(), *original_revision);
        let handoff = candidate.previous_selection();
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        if self.copy_save_preview.is_some() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let check = || {
                runtime_check()?;
                receipt.verify_published_batch()
            };
            receipt.creations().commit_save_only(
                publication,
                registration,
                handoff,
                receipt.candidates(),
                original,
                &check,
            )
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = self.file_receipt.as_ref().expect("verified files").files();
            let check = || {
                runtime_check()?;
                files.published_sources(preview.plan())?;
                Ok(())
            };
            publication.commit_save_only(
                registration,
                handoff,
                preview.plan(),
                files,
                original,
                &check,
            )
        }
    }

    pub(super) async fn prepare_copy_save_preview_plan(
        &self,
        node: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<EditorTailscaleCopySavePreview> {
        let draft = self.draft.as_ref().expect("authorized draft");
        let login = self.login.as_ref().expect("authorized login");
        let identity = self.identity.as_ref().expect("authorized identity");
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
        login
            .verify_save_identity(
                draft.inputs.source_path(),
                candidate.candidate_profile(),
                section_name,
                identity,
            )
            .map_err(|_| anyhow!("Identity save does not match the authorized scope"))?;
        Ok(EditorTailscaleCopySavePreview::new(candidate))
    }

    pub(super) async fn prepare_save_preview_plan(
        &self,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<EditorTailscaleSavePreview> {
        let draft = self.draft.as_ref().expect("authorized draft");
        let login = self.login.as_ref().expect("authorized login");
        let identity = self.identity.as_ref().expect("authorized identity");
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
        login
            .verify_save_identity(
                draft.inputs.source_path(),
                &candidate.profile,
                section,
                identity,
            )
            .map_err(|_| anyhow!("Identity save does not match the authorized scope"))?;
        Ok(EditorTailscaleSavePreview::new(plan, candidate))
    }

    pub(super) async fn finalize_and_activate_production_candidate(
        &mut self,
        control: DraftControl<'_>,
        guard: &crate::runtime::control::EditorActivationGuard<'_>,
        current: Arc<RuntimeSnapshot>,
        mut candidate: ProductionCandidate,
    ) -> Result<String> {
        let publication = self.publication.as_mut().expect("decided journal");
        let registration = self.registration.as_mut().expect("verified registration");
        let draft_inputs = &self.draft.as_ref().expect("owned draft").inputs;
        let copy_files = self.copy_file_receipt.as_ref();
        let ordinary_files = self.file_receipt.as_ref();
        #[cfg(test)]
        let activation_receipt_gate = self.activation_receipt_gate.take();

        let verify_files = || -> Result<()> {
            if let Some(receipt) = copy_files {
                receipt.verify_published_batch()?;
            } else {
                let receipt = ordinary_files.expect("verified files");
                receipt
                    .files()
                    .published_sources(receipt.preview().plan())?;
            }
            Ok(())
        };
        verify_files()?;
        let handoff = candidate.previous_selection();
        if let Some(receipt) = copy_files {
            receipt.creations().finalize_runtime_identity(
                publication,
                registration,
                handoff,
                receipt.candidates(),
            )?;
        } else {
            let receipt = ordinary_files.expect("verified files");
            publication.finalize_runtime_identity(
                registration,
                handoff,
                receipt.preview().plan(),
                receipt.files(),
            )?;
        }
        // The owning blocking worker completes this handoff even when its caller
        // stops waiting. A durable decision no longer grants cancellation rollback.
        candidate.save_plan().verify(
            &current,
            candidate.graph(),
            control.plane().editor_reload_config(),
        )?;
        candidate
            .graph()
            .engine
            .warm_dynamic_policy_routes(Arc::clone(&candidate.graph().dns))
            .await;
        control.read_editor_test_runtime_snapshot(draft_inputs)?;
        verify_files()?;
        let expected_address =
            Arc::as_ptr(candidate.graph().0.as_ref().expect("owned graph")) as usize;
        let snapshot = Arc::get_mut(candidate.graph_mut().0.as_mut().expect("owned graph"))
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
        let (snapshot, stores) = candidate.into_activation_parts();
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
        if let Some((started, gate)) = activation_receipt_gate {
            started.notify_one();
            gate.acquire_owned().await?.forget();
        }
        verify_files()?;
        publication.record_runtime_activation(&active)
    }
}
