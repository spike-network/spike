//! Physical phase guards for an immutable, validated named-tunnel copy batch.

use super::*;
use crate::file::management::{ProfileFileFingerprint, fingerprint};
use crate::profile_source_edit::{
    ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource, verify_profile_source_edit,
};
use std::sync::Arc;

/// A validated copy draft retained with its original inputs. This does not
/// publish files, authorize identity publication, or approve runtime activation.
#[doc(hidden)]
pub struct PreparedNamedTunnelCopySave {
    origin: Arc<CachedNamedTunnelCopyGraphSources>,
    proxy_path: PathBuf,
    plan: crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan,
    fingerprints: Vec<ProfileFileFingerprint>,
    targets: Vec<ProfileSourceTarget>,
    dependencies: BTreeMap<PathBuf, Option<String>>,
    original_digest: String,
    original_conditions: String,
    candidate_digest: String,
    candidate_conditions: String,
    expanded_rule_digest: String,
    shared_references: Vec<profile::KeystoreReferenceChange>,
    candidate: remote_include::ProfileWithDocuments,
}

pub(crate) struct CopyJournalBinding {
    pub profile_path: PathBuf,
    pub cache_dir: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub namespace_binding: String,
    pub generation_guard: String,
    pub publication_guard: String,
    pub plan_sha256: String,
    pub candidate_profile_sha256: String,
    pub fingerprints: Vec<ProfileFileFingerprint>,
    pub targets: Vec<ProfileSourceTarget>,
    pub absent_dependencies: Vec<PathBuf>,
}

pub(crate) struct CreationSealInputs<'a> {
    pub expected: BTreeMap<PathBuf, &'a str>,
    pub expected_count: usize,
    pub originals: BTreeSet<[u64; 2]>,
    pub original_paths: BTreeSet<&'a PathBuf>,
}

#[derive(Serialize)]
pub(crate) struct CopyReplacementFilePlan<'a> {
    edit: &'a crate::file::named_tunnel_editor::NamedTunnelProxyEditPlan,
    candidate_sha256: &'a str,
    fingerprints: &'a [ProfileFileFingerprint],
    source_targets: &'a [ProfileSourceTarget],
}

impl CopyReplacementFilePlan<'_> {
    pub(crate) fn documents(&self) -> &[profile::PolicyFileEdit] {
        &self.edit.documents
    }

    pub(crate) fn fingerprints(&self) -> &[ProfileFileFingerprint] {
        self.fingerprints
    }

    pub(crate) fn source_targets(&self) -> &[ProfileSourceTarget] {
        self.source_targets
    }
}

impl CachedNamedTunnelCopyGraphSources {
    /// Freeze the final candidate before entering a multi-file transaction.
    pub async fn prepare_node_save(
        self: Arc<Self>,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<PreparedNamedTunnelCopySave> {
        let proxy_path = draft.proxy_path.canonicalize()?;
        let (plan, candidate) = self.validate_node_draft_candidate(draft).await?;
        self.prepare_save_plan(proxy_path, plan, candidate, Vec::new())
            .await
    }

    pub async fn prepare_node_keystore_save(
        self: Arc<Self>,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
        keystore: &preview::EditorKeystoreDraft,
        acknowledge_shared_references: bool,
    ) -> Result<PreparedNamedTunnelCopySave> {
        let proxy_path = draft.proxy_path.canonicalize()?;
        let joint = self.plan_node_keystore_draft(draft, keystore).await?;
        ensure!(
            joint.shared_references.is_empty() || acknowledge_shared_references,
            "Keystore material is shared; confirm the affected references"
        );
        self.prepare_save_plan(
            proxy_path,
            joint.plan,
            joint.candidate,
            joint.shared_references,
        )
        .await
    }

    async fn prepare_save_plan(
        self: Arc<Self>,
        proxy_path: PathBuf,
        plan: crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan,
        candidate: remote_include::ProfileWithDocuments,
        shared_references: Vec<profile::KeystoreReferenceChange>,
    ) -> Result<PreparedNamedTunnelCopySave> {
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        let edited: BTreeSet<_> = plan
            .edit
            .documents
            .iter()
            .map(|document| document.path.clone())
            .collect();
        let mut paths: BTreeSet<_> = preview::input_fingerprints(
            &cached.loaded.profile,
            &cached.root,
            &cached.lease.root,
            self.installed_dir.as_deref(),
        )?
        .into_keys()
        .map(|path| dependency_path(&path, &cached.lease.root))
        .filter(|path| !edited.contains(path))
        .collect();
        if let Some(directory) = &self.installed_dir {
            paths.insert(directory.join("index.json"));
        }
        let mut options =
            preview::resource_expand_options(&cached, self.installed_dir.as_deref(), &[]).await?;
        options.retain_local_texts = true;
        let mut resources = BTreeSet::new();
        let expanded_rule_digest = rule_digest(
            &cached.loaded.profile,
            &cached.root,
            &mut options,
            &mut resources,
        )?;
        options.local_texts_only = true;
        ensure!(
            rule_digest(
                &candidate.profile,
                &cached.root,
                &mut options,
                &mut resources
            )? == expanded_rule_digest,
            "Copied node changed expanded rule resources"
        );
        paths.extend(
            resources
                .into_iter()
                .map(|path| dependency_path(&path, &cached.lease.root))
                .filter(|path| !edited.contains(path)),
        );
        let dependencies = dependency_fingerprints(&paths)?;
        let fingerprints = plan
            .edit
            .documents
            .iter()
            .map(|document| fingerprint(&document.path, Some(document.original.as_bytes())))
            .collect::<Result<Vec<_>>>()?;
        let targets = plan
            .edit
            .documents
            .iter()
            .map(|document| {
                Ok(ProfileSourceTarget {
                    path: document.path.clone(),
                    target: document.path.canonicalize()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let prepared = PreparedNamedTunnelCopySave {
            original_digest: profile_digest(&cached.loaded.profile)?,
            original_conditions: include_conditions_digest(&cached.loaded.profile)?,
            candidate_digest: profile_digest(&candidate.profile)?,
            candidate_conditions: include_conditions_digest(&candidate.profile)?,
            expanded_rule_digest,
            origin: self,
            proxy_path,
            plan,
            fingerprints,
            targets,
            dependencies,
            shared_references,
            candidate,
        };
        prepared.verify(ProfileSourceEditPhase::Original).await?;
        Ok(prepared)
    }
}

impl PreparedNamedTunnelCopySave {
    pub(crate) fn replacement_file_plan(&self) -> CopyReplacementFilePlan<'_> {
        CopyReplacementFilePlan {
            edit: &self.plan.edit,
            candidate_sha256: &self.candidate_digest,
            fingerprints: &self.fingerprints,
            source_targets: &self.targets,
        }
    }

    pub(crate) async fn verify_publication_dependencies(&self) -> Result<()> {
        let lease = CacheRead::open(&self.origin.cache_dir).await?;
        ensure!(
            lease.root == self.origin.cache_generation,
            "Copied node cache generation changed during publication"
        );
        ensure!(
            self.origin.requested_path.canonicalize()? == self.origin.graph.root.path,
            "Copied node root location changed"
        );
        let paths = self.dependencies.keys().cloned().collect();
        ensure!(
            dependency_fingerprints(&paths)? == self.dependencies,
            "Copied node publication dependencies changed"
        );
        Ok(())
    }

    pub(crate) fn journal_binding(&self) -> Result<CopyJournalBinding> {
        ensure!(
            dependency_fingerprints(&self.dependencies.keys().cloned().collect())?
                == self.dependencies,
            "Copy journal dependencies changed"
        );
        fn digest(value: &impl Serialize) -> Result<String> {
            Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
        }
        let mut fingerprints = self.fingerprints.clone();
        let mut targets: Vec<_> = self
            .targets
            .iter()
            .map(|source| ProfileSourceTarget {
                path: source.path.clone(),
                target: source.target.clone(),
            })
            .collect();
        let mut absent_dependencies = Vec::new();
        for (path, expected) in &self.dependencies {
            if expected.is_some() {
                fingerprints.push(fingerprint(path, None)?);
                targets.push(ProfileSourceTarget {
                    path: path.clone(),
                    target: path.canonicalize()?,
                });
            } else {
                absent_dependencies.push(path.clone());
            }
        }
        let creations: Vec<_> = self
            .plan
            .new_documents
            .iter()
            .map(|document| (&document.path, &document.origin, &document.source))
            .collect();
        ensure!(
            dependency_fingerprints(&self.dependencies.keys().cloned().collect())?
                == self.dependencies,
            "Copy journal dependencies changed"
        );
        Ok(CopyJournalBinding {
            profile_path: self.origin.graph.root.path.clone(),
            cache_dir: self.origin.cache_dir.clone(),
            installed_dir: self.origin.installed_dir.clone(),
            namespace_binding: self.origin.binding.clone(),
            generation_guard: digest(&(
                &self.origin.cache_generation,
                &self.dependencies,
                &self.original_digest,
                &self.original_conditions,
            ))?,
            publication_guard: digest(&(
                &self.dependencies,
                &self.candidate_digest,
                &self.candidate_conditions,
                &self.expanded_rule_digest,
            ))?,
            plan_sha256: digest(&(&self.plan.edit, creations, &fingerprints, &targets))?,
            candidate_profile_sha256: self.candidate_digest.clone(),
            fingerprints,
            targets,
            absent_dependencies,
        })
    }

    /// The same final candidate used to freeze the physical save plan.
    /// Reading it does not authorize identity publication or runtime activation.
    pub fn candidate_profile(&self) -> &Profile {
        &self.candidate.profile
    }

    #[cfg(test)]
    pub(crate) fn candidate_remote_document_summary(
        &self,
        url: &str,
    ) -> (usize, Option<&str>, bool) {
        (
            self.candidate.remote_documents.len(),
            self.candidate
                .remote_documents
                .get(url)
                .map(|document| document.text.as_ref()),
            self.candidate
                .remote_resources
                .iter()
                .any(|resource| resource.url == url),
        )
    }

    pub(crate) fn profile_path(&self) -> &Path {
        &self.origin.graph.root.path
    }

    pub(crate) fn matches_candidate_profile(&self, profile: &Profile) -> Result<bool> {
        Ok(serde_json::to_value(profile)? == serde_json::to_value(&self.candidate.profile)?)
    }

    pub(crate) async fn load_production_publication_snapshot(
        &self,
        revision: u64,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    ) -> Result<Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        crate::runtime::snapshot::load_publication_runtime_snapshot(
            &self.origin.graph.root.path,
            revision,
            stores,
            directories,
            options,
            &self.candidate,
            identity,
        )
        .await
    }

    pub(crate) async fn load_editor_publication_snapshot(
        &self,
        revision: u64,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        physical: &crate::runtime::dns::EditorPhysicalNetwork,
        identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    ) -> Result<Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        crate::runtime::snapshot::load_editor_publication_snapshot(
            &self.origin.graph.root.path,
            revision,
            stores,
            directories,
            options,
            crate::runtime::snapshot::EditorPreview {
                physical,
                namespace: &self.candidate,
            },
            identity,
        )
        .await
    }

    pub fn preview_json(&self, id: Option<u64>) -> serde_json::Value {
        let creations: Vec<_> = self
            .plan
            .new_documents
            .iter()
            .map(|document| {
                serde_json::json!({
                    "path": document.path,
                    "source": document.source,
                })
            })
            .collect();
        let mut value = serde_json::json!({
            "documents": self.plan.edit.documents,
            "creations": creations,
            "fingerprints": self.fingerprints,
            "section": self.plan.edit.section,
            "name": self.plan.edit.name,
            "shared_references": self.shared_references,
        });
        if let Some(id) = id {
            value["id"] = serde_json::json!(id);
        }
        value
    }

    pub(crate) fn total_document_count(&self) -> usize {
        self.plan.edit.documents.len() + self.plan.new_documents.len()
    }

    pub(crate) fn tailscale_section_name(&self, error_message: &str) -> Result<&str> {
        ensure!(self.plan.edit.section == "Tailscale", "{error_message}");
        Ok(&self.plan.edit.name)
    }

    pub(crate) fn verify_original_sources(
        &self,
        fingerprints: &[ProfileFileFingerprint],
        targets: &[ProfileSourceTarget],
    ) -> Result<()> {
        verify_profile_source_edit(
            &self.plan.edit.documents,
            fingerprints,
            targets,
            ProfileSourceEditPhase::Original,
        )
    }

    pub(crate) fn candidate_source_sha256(&self, target: &Path) -> Option<String> {
        self.plan
            .edit
            .documents
            .iter()
            .find(|document| document.path == target)
            .map(|document| hex::encode(Sha256::digest(document.source.as_bytes())))
    }

    pub(crate) fn verify_creation_guards<'a>(
        &self,
        creations: impl ExactSizeIterator<Item = (&'a Path, &'a str)>,
    ) -> Result<()> {
        let expected: BTreeMap<_, _> = self
            .plan
            .new_documents
            .iter()
            .map(|document| {
                (
                    document.path.as_path(),
                    hex::encode(Sha256::digest(document.source.as_bytes())),
                )
            })
            .collect();
        let mut creations = creations;
        ensure!(
            expected.len() == creations.len()
                && creations.all(
                    |(target, sha256)| expected.get(target).map(String::as_str) == Some(sha256)
                ),
            "Copy creation checkpoint does not match the plan"
        );
        Ok(())
    }

    pub(crate) fn creation_seal_inputs(&self) -> CreationSealInputs<'_> {
        let expected: BTreeMap<_, _> = self
            .plan
            .new_documents
            .iter()
            .map(|document| (document.path.clone(), document.source.as_str()))
            .collect();
        let originals: BTreeSet<_> = self
            .fingerprints
            .iter()
            .filter_map(|source| source.identity)
            .collect();
        let original_paths: BTreeSet<_> = self
            .plan
            .edit
            .documents
            .iter()
            .map(|document| &document.path)
            .collect();
        CreationSealInputs {
            expected,
            expected_count: self.plan.new_documents.len(),
            originals,
            original_paths,
        }
    }

    pub fn shared_references(&self) -> &[profile::KeystoreReferenceChange] {
        &self.shared_references
    }

    /// Restore draft admission only after the owned batch has been fully undone.
    /// Virtual paths and original field preconditions stay unchanged.
    pub async fn rebind_after_rollback(
        &self,
        restored: &[PublishedProfileSource],
        proxy_path: &Path,
        definition: &profile::ProxyDefinition,
        cache_handoff: bool,
    ) -> Result<(
        preview::CachedNamedTunnelProxySources,
        CachedNamedTunnelCopyGraphSources,
    )> {
        ensure!(
            proxy_path.canonicalize()? == self.proxy_path,
            "Copied node source changed"
        );
        let verified = self
            .verify_loaded(ProfileSourceEditPhase::Restored(restored), cache_handoff)
            .await?;
        let binding = verified["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Copy binding is unavailable"))?;
        let cached = preview::load_cached_sources(
            &self.origin.requested_path,
            &self.origin.cache_dir,
            self.origin.installed_dir.as_deref(),
            Some(binding),
        )
        .await?;
        let (_, sources) = include_source_documents(&cached)?;
        let fresh = CachedNamedTunnelCopyGraphSources {
            requested_path: self.origin.requested_path.clone(),
            cache_dir: self.origin.cache_dir.clone(),
            installed_dir: self.origin.installed_dir.clone(),
            binding: cached.binding.clone(),
            cache_generation: cached.lease.root.clone(),
            section: self.origin.section.clone(),
            new_name: self.origin.new_name.clone(),
            sources,
            module_documents: self.origin.module_documents.clone(),
            graph: profile::LinkedSectionGraphPlan {
                root: self.origin.graph.root.clone(),
                new_documents: self
                    .origin
                    .graph
                    .new_documents
                    .iter()
                    .map(|document| profile::PlannedLinkedSectionDocument {
                        origin: document.origin.clone(),
                        path: document.path.clone(),
                        source: document.source.clone(),
                    })
                    .collect(),
            },
        };
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &fresh.requested_path,
            proxy_path,
            &fresh.cache_dir,
            fresh.installed_dir.as_deref(),
            definition,
            Some(&fresh.binding),
        )
        .await?;
        ensure!(
            snapshot.sources.section == fresh.section.name
                && snapshot.sources.name == fresh.new_name,
            "Copied node retry does not reference the prepared tunnel"
        );
        fresh.verify_sources().await?;
        self.verify_loaded(ProfileSourceEditPhase::Restored(restored), cache_handoff)
            .await?;
        Ok((snapshot, fresh))
    }

    pub fn fingerprints(&self) -> &[ProfileFileFingerprint] {
        &self.fingerprints
    }

    pub fn plan(&self) -> &crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan {
        &self.plan
    }

    /// Check the complete physical batch. Published receipts include changed
    /// existing files and every creation; restored receipts include only changed
    /// existing files, after all creations have been removed by their owner.
    pub async fn verify(&self, phase: ProfileSourceEditPhase<'_>) -> Result<()> {
        if matches!(phase, ProfileSourceEditPhase::Original) {
            self.origin.verify_sources().await?;
        }
        let lease = CacheRead::open(&self.origin.cache_dir).await?;
        ensure!(
            lease.root == self.origin.cache_generation,
            "Copied node cache generation changed"
        );
        self.verify_files(&phase)
    }

    /// Compare the actual loaded namespace with the frozen candidate or original.
    /// A cache handoff permits only byte-equivalent bound resource successors;
    /// it does not prove that an active runtime has adopted this configuration.
    pub async fn verify_loaded(
        &self,
        phase: ProfileSourceEditPhase<'_>,
        cache_handoff: bool,
    ) -> Result<serde_json::Value> {
        ensure!(
            !cache_handoff || !matches!(phase, ProfileSourceEditPhase::Original),
            "Copied node cache handoff requires published or restored files"
        );
        self.verify_files(&phase)?;
        let current = preview::load_cached_sources(
            &self.origin.requested_path,
            &self.origin.cache_dir,
            self.origin.installed_dir.as_deref(),
            None,
        )
        .await?;
        ensure!(
            cache_handoff || current.lease.root == self.origin.cache_generation,
            "Copied node cache generation changed before handoff"
        );
        verify_cache_dependency_successor(
            &self.dependencies,
            &self.origin.cache_generation,
            &current.lease.root,
        )?;
        let (digest, conditions) = if matches!(phase, ProfileSourceEditPhase::Published(_)) {
            (&self.candidate_digest, &self.candidate_conditions)
        } else {
            (&self.original_digest, &self.original_conditions)
        };
        ensure!(
            profile_digest(&current.loaded.profile)? == *digest
                && include_conditions_digest(&current.loaded.profile)? == *conditions,
            "Copied node loaded configuration does not match its phase"
        );
        let mut options =
            preview::resource_expand_options(&current, self.origin.installed_dir.as_deref(), &[])
                .await?;
        options.retain_local_texts = true;
        let mut resources = BTreeSet::new();
        ensure!(
            rule_digest(
                &current.loaded.profile,
                &current.root,
                &mut options,
                &mut resources
            )? == self.expanded_rule_digest,
            "Copied node loaded rule resources changed"
        );
        for path in resources {
            let path = dependency_path(&path, &current.lease.root);
            let original = path.strip_prefix(&current.lease.root).map_or_else(
                |_| path.clone(),
                |relative| self.origin.cache_generation.join(relative),
            );
            ensure!(
                self.dependencies.contains_key(&original)
                    || self
                        .plan
                        .edit
                        .documents
                        .iter()
                        .any(|document| document.path == original),
                "Copied node acquired an unbound rule resource"
            );
        }
        self.verify_files(&phase)?;
        Ok(serde_json::json!({"valid":true,"binding":current.binding}))
    }

    fn verify_files(&self, phase: &ProfileSourceEditPhase<'_>) -> Result<()> {
        let (receipts, restored) = match &phase {
            ProfileSourceEditPhase::Original => (None, false),
            ProfileSourceEditPhase::Published(receipts) => (Some(*receipts), false),
            ProfileSourceEditPhase::Restored(receipts) => (Some(*receipts), true),
        };
        let changed: BTreeSet<_> = self
            .plan
            .edit
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| document.path.as_path())
            .collect();
        if let Some(receipts) = receipts {
            let mut expected = changed.clone();
            if !restored {
                expected.extend(self.plan.new_documents.iter().map(|doc| doc.path.as_path()));
            }
            let actual: BTreeSet<_> = receipts
                .iter()
                .map(|receipt| receipt.path.as_path())
                .collect();
            ensure!(
                actual.len() == receipts.len() && actual == expected,
                "Copied node publication identities do not match its files"
            );
        }
        let existing_receipts: Vec<_> = receipts
            .unwrap_or_default()
            .iter()
            .filter(|receipt| changed.contains(receipt.path.as_path()))
            .map(|receipt| PublishedProfileSource {
                path: receipt.path.clone(),
                identity: receipt.identity,
            })
            .collect();
        let creation_receipts: Vec<_> = receipts
            .unwrap_or_default()
            .iter()
            .filter(|receipt| !changed.contains(receipt.path.as_path()))
            .map(|receipt| PublishedProfileSource {
                path: receipt.path.clone(),
                identity: receipt.identity,
            })
            .collect();
        let existing_phase = match &phase {
            ProfileSourceEditPhase::Original => ProfileSourceEditPhase::Original,
            ProfileSourceEditPhase::Published(_) => {
                ProfileSourceEditPhase::Published(&existing_receipts)
            }
            ProfileSourceEditPhase::Restored(_) => {
                ProfileSourceEditPhase::Restored(&existing_receipts)
            }
        };
        verify_profile_source_edit(
            &self.plan.edit.documents,
            &self.fingerprints,
            &self.targets,
            existing_phase,
        )?;
        let files: Vec<_> = self
            .plan
            .new_documents
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .collect();
        let creation_phase = match &phase {
            ProfileSourceEditPhase::Original => ProfileSourceEditPhase::Original,
            ProfileSourceEditPhase::Published(_) => {
                ProfileSourceEditPhase::Published(&creation_receipts)
            }
            ProfileSourceEditPhase::Restored(_) => {
                ProfileSourceEditPhase::Restored(&creation_receipts)
            }
        };
        graph_copy::verify_created_files(
            self.origin
                .graph
                .root
                .path
                .parent()
                .ok_or_else(|| anyhow!("Copy folder is unavailable"))?,
            &files,
            &creation_phase,
        )?;
        ensure!(
            self.origin.requested_path.canonicalize()? == self.origin.graph.root.path,
            "Copied node root location changed"
        );
        let paths = self.dependencies.keys().cloned().collect();
        ensure!(
            dependency_fingerprints(&paths)? == self.dependencies,
            "Copied node dependencies changed"
        );
        Ok(())
    }
}

/// Immutable original-source binding for a named tunnel copy graph. This is
/// not a candidate validation result or permission to publish files.
#[doc(hidden)]
pub struct CachedNamedTunnelCopyGraphSources {
    requested_path: PathBuf,
    cache_dir: PathBuf,
    installed_dir: Option<PathBuf>,
    binding: String,
    cache_generation: PathBuf,
    section: LinkedProfileSection,
    new_name: String,
    sources: Vec<PolicyFileEdit>,
    module_documents: BTreeSet<PathBuf>,
    graph: profile::LinkedSectionGraphPlan,
}

/// Private editor projection of an immutable, not-yet-published copy source.
#[derive(Serialize)]
pub struct NamedTunnelCopyEditorSource {
    pub path: PathBuf,
    pub origin: PathBuf,
    pub module: bool,
    pub local_declarations: usize,
}

impl CachedNamedTunnelCopyGraphSources {
    pub fn graph(&self) -> &profile::LinkedSectionGraphPlan {
        &self.graph
    }

    #[cfg(test)]
    pub(super) fn module_documents(&self) -> &BTreeSet<PathBuf> {
        &self.module_documents
    }

    pub fn source_documents(&self) -> &[PolicyFileEdit] {
        &self.sources
    }

    pub fn namespace_binding(&self) -> &str {
        &self.binding
    }

    pub fn editor_sources(&self) -> Result<Vec<NamedTunnelCopyEditorSource>> {
        std::iter::once((
            &self.graph.root.path,
            &self.graph.root.path,
            &self.graph.root.source,
        ))
        .chain(
            self.graph
                .new_documents
                .iter()
                .map(|document| (&document.path, &document.origin, &document.source)),
        )
        .map(|(path, origin, source)| {
            let physical = profile::parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Copied tunnel editor source is invalid"))?;
            let local_declarations = physical
                .sections_named(&self.section.name)
                .filter(|block| block.arg.as_deref() == Some(&self.new_name))
                .flat_map(|block| &block.entries)
                .filter(|entry| matches!(entry, profile::Entry::KeyValue { .. }))
                .count();
            Ok(NamedTunnelCopyEditorSource {
                path: path.clone(),
                origin: origin.clone(),
                module: self.module_documents.contains(path),
                local_declarations,
            })
        })
        .collect()
    }

    /// Join a bound node draft to this original graph. Only copied tunnel
    /// declarations may change; candidate validation and publication are separate.
    pub async fn plan_node_draft(
        &self,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan> {
        ensure!(
            draft.profile_path.canonicalize()? == self.graph.root.path
                && draft.installed_dir == self.installed_dir,
            "Copied node draft belongs to a different configuration environment"
        );
        self.verify_sources().await?;
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &draft.profile_path,
            &draft.proxy_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            draft.mutation.definition(),
            Some(&self.binding),
        )
        .await?;
        ensure!(
            snapshot.sources.binding == draft.expected_binding,
            "Configuration sources changed; reopen the editor"
        );
        ensure!(
            snapshot.sources.section == self.section.name && snapshot.sources.name == self.new_name,
            "Copied node draft does not reference the prepared tunnel"
        );
        let original_name = self
            .section
            .arg
            .as_deref()
            .ok_or_else(|| anyhow!("Copy origin section is unavailable"))?;
        crate::file::named_tunnel_sources::validate_copy_origin(
            &draft,
            &snapshot.sources,
            original_name,
        )?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        crate::file::named_tunnel_sources::validate_copy_namespace(
            &snapshot.sources,
            &cached.loaded.profile,
            original_name,
        )?;
        ensure!(
            snapshot
                .sources
                .tunnel_sources
                .iter()
                .any(|source| source.path == self.graph.root.path && !source.read_only),
            "Copy destination is read-only"
        );
        for source in &draft.tunnel_sources {
            ensure!(
                source.path == self.graph.root.path
                    || self
                        .graph
                        .new_documents
                        .iter()
                        .any(|document| document.path == source.path),
                "Tunnel changes must target the prepared copy"
            );
        }
        let graph = profile::LinkedSectionGraphPlan {
            root: self.graph.root.clone(),
            new_documents: self
                .graph
                .new_documents
                .iter()
                .map(|document| profile::PlannedLinkedSectionDocument {
                    origin: document.origin.clone(),
                    path: document.path.clone(),
                    source: document.source.clone(),
                })
                .collect(),
        };
        let mut plan =
            crate::file::named_tunnel_editor::plan_copied_named_tunnel_graph_edit_with_modules(
                crate::file::named_tunnel_editor::NamedTunnelProxyDraft {
                    documents: snapshot.sources.documents,
                    proxy_path: snapshot.sources.proxy_path,
                    mutation: draft.mutation,
                    tunnel_sources: draft.tunnel_sources,
                },
                graph,
                &self.module_documents,
            )?;
        let modules: Vec<_> = self
            .graph
            .new_documents
            .iter()
            .filter(|document| {
                document
                    .path
                    .extension()
                    .is_some_and(|extension| extension == "sgmodule")
            })
            .collect();
        if !modules.is_empty() {
            let root = plan
                .edit
                .documents
                .iter_mut()
                .find(|document| document.path == self.graph.root.path)
                .ok_or_else(|| anyhow!("Copied node root is unavailable"))?;
            if !root.source.ends_with('\n') {
                root.source.push('\n');
            }
            root.source.push_str("[Module]\n");
            for module in modules {
                let filename = module
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("Copied module filename is unavailable"))?;
                let name = module
                    .path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("Copied module name is unavailable"))?;
                root.source.push_str(&format!("{name} = {filename}\n"));
            }
        }
        ensure!(
            plan.edit
                .documents
                .iter()
                .all(|document| document.source.len() <= 8 * 1024 * 1024)
                && plan
                    .new_documents
                    .iter()
                    .all(|document| document.source.len() <= 8 * 1024 * 1024)
                && plan
                    .edit
                    .documents
                    .iter()
                    .map(|document| document.source.len())
                    .chain(
                        plan.new_documents
                            .iter()
                            .map(|document| document.source.len())
                    )
                    .sum::<usize>()
                    <= 32 * 1024 * 1024,
            "Copied node candidate exceeds the document size limits"
        );
        self.verify_sources().await?;
        Ok(plan)
    }

    /// Expand a newly planned draft and apply its original and copied module
    /// layers without creating files or activating runtime state.
    pub async fn validate_node_draft(
        &self,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan> {
        Ok(self.validate_node_draft_candidate(draft).await?.0)
    }

    /// Compose the retained copy graph and bound Keystore edits before any writes.
    pub async fn plan_node_keystore_draft(
        &self,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
        keystore: &preview::EditorKeystoreDraft,
    ) -> Result<NamedTunnelCopyKeystoreDraftPlan> {
        ensure!(
            serde_json::to_vec(&draft)?
                .len()
                .saturating_add(serde_json::to_vec(keystore)?.len())
                <= 4 * 1024 * 1024,
            "Editor save draft exceeds the input limit"
        );
        let proxy_path = draft.proxy_path.canonicalize()?;
        let node_name = match &draft.mutation {
            crate::file::named_tunnel_editor::ProxyDraftMutation::Duplicate { name, .. } => {
                name.clone()
            }
            _ => return Err(anyhow!("Independent copy requires a duplicated node")),
        };
        let check_fields = !self.module_documents.is_empty() && !draft.tunnel_sources.is_empty();
        let mut plan = self.plan_node_draft(draft).await?;
        let sources = preview::EditorTestSources::load(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        let candidate = sources
            .keystore_graph_draft_candidate(
                Some(keystore),
                &plan.edit.documents,
                &plan.new_documents,
            )
            .await?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        check_document_errors(&cached.loaded.profile, &candidate.namespace.profile)?;
        if check_fields {
            crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
                &candidate.namespace.profile,
                &self.new_name,
                false,
            )?;
        }
        let node_document = candidate
            .documents
            .iter()
            .find(|document| document.path == proxy_path)
            .ok_or_else(|| anyhow!("Copied node candidate is missing"))?;
        let node_line = profile::proxy_profile_entries(&node_document.source)
            .map_err(|_| anyhow!("Copied node candidate is invalid"))?
            .into_iter()
            .find(|entry| entry.name == node_name)
            .ok_or_else(|| anyhow!("Copied node candidate row is missing"))?
            .line;
        let shared_references = profile::keystore_reference_changes(
            &cached.loaded.profile,
            &candidate.namespace.profile,
        )
        .map_err(|_| anyhow!("Keystore references cannot be completely inspected"))?
        .into_iter()
        .filter(|reference| {
            !(reference.section == "Proxy"
                && reference.owner_name == node_name
                && reference.line == node_line
                && reference
                    .file
                    .as_ref()
                    .and_then(|path| path.canonicalize().ok())
                    .as_ref()
                    == Some(&proxy_path))
        })
        .collect();
        plan.edit.documents = candidate.documents;
        plan.new_documents = candidate.new_documents;
        self.verify_sources().await?;
        Ok(NamedTunnelCopyKeystoreDraftPlan {
            plan,
            shared_references,
            candidate: candidate.namespace,
        })
    }

    async fn validate_node_draft_candidate(
        &self,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<(
        crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan,
        remote_include::ProfileWithDocuments,
    )> {
        let edits_module_context =
            !self.module_documents.is_empty() && !draft.tunnel_sources.is_empty();
        let plan = self.plan_node_draft(draft).await?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        let mut local = HashMap::new();
        let mut remote = HashMap::new();
        for source in &self.sources {
            if remote_cache::looks_like_url(&source.path.to_string_lossy()) {
                remote.insert(
                    source.path.to_string_lossy().into_owned(),
                    profile::RemoteIncludeDocument {
                        source: source.path.clone(),
                        text: source.original.clone(),
                    },
                );
            } else {
                let path = source.path.canonicalize()?;
                let previous = local.insert(path, source.original.clone());
                ensure!(
                    previous.is_none_or(|previous| previous == source.original),
                    "Copied tunnel source aliases changed"
                );
            }
        }
        for document in &plan.edit.documents {
            let current = local
                .get_mut(&document.path)
                .ok_or_else(|| anyhow!("Copied node source is outside the bound namespace"))?;
            ensure!(
                *current == document.original,
                "Copied node original source changed"
            );
            *current = document.source.clone();
        }
        let mut module_sources = BTreeMap::new();
        for document in &plan.new_documents {
            ensure!(
                local
                    .insert(document.path.clone(), document.source.clone())
                    .is_none(),
                "Copied tunnel candidate paths conflict"
            );
            module_sources.insert(document.path.clone(), document.source.clone());
        }
        let parsed = profile::parse_planned_profile(
            &self.graph.root.path,
            &ParseOptions::default(),
            local,
            remote,
        )
        .map_err(|_| anyhow!("Copied node candidate is invalid"))?;
        let candidate = remote_include::apply_planned_modules(
            parsed,
            &self.graph.root.path,
            &ParseOptions::default(),
            self.installed_dir.as_deref(),
            &module_sources,
        )
        .map_err(|_| anyhow!("Copied node module candidate is invalid"))?;
        check_document_errors(&cached.loaded.profile, &candidate)?;
        if edits_module_context {
            crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
                &candidate,
                &self.new_name,
                false,
            )?;
        }
        self.verify_sources().await?;
        Ok((
            plan,
            remote_include::ProfileWithDocuments {
                profile: candidate,
                remote_documents: cached.loaded.remote_documents,
                remote_resources: cached.loaded.remote_resources,
            },
        ))
    }

    pub(crate) async fn editor_draft_namespace(
        &self,
        path: &Path,
        binding: &str,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
        keystore: Option<&preview::EditorKeystoreDraft>,
    ) -> Result<remote_include::ProfileWithDocuments> {
        ensure!(
            self.binding == binding
                && self.requested_path.canonicalize()? == path.canonicalize()?,
            "Editor copy graph does not match the test source"
        );
        if let Some(keystore) = keystore {
            Ok(self
                .plan_node_keystore_draft(draft, keystore)
                .await?
                .candidate)
        } else {
            Ok(self.validate_node_draft_candidate(draft).await?.1)
        }
    }

    pub(crate) async fn verify_authorization_sources(
        &self,
        path: &Path,
        binding: &str,
        name: &str,
        candidate: &Profile,
    ) -> Result<()> {
        ensure!(
            self.section.name == "Tailscale"
                && self.new_name == name
                && self.binding == binding
                && self.requested_path.canonicalize()? == path.canonicalize()?,
            "Authorization copy graph does not match the source"
        );
        self.verify_sources().await?;
        let owned: BTreeSet<_> = self
            .editor_sources()?
            .into_iter()
            .filter(|source| !source.module)
            .map(|source| source.path)
            .collect();
        let mut found = false;
        for section in candidate
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name))
        {
            found = true;
            ensure!(
                section.file.is_some(),
                "Authorization tunnel has no owned source"
            );
            for origin in section
                .file
                .iter()
                .chain(section.entries.iter().filter_map(|entry| entry.file()))
            {
                ensure!(
                    owned.contains(origin),
                    "Authorization copy source is unrelated"
                );
            }
        }
        ensure!(found, "Authorization tunnel is unavailable");
        self.verify_sources().await
    }

    /// Original inputs and generated destination absence only; not save approval.
    pub async fn verify_sources(&self) -> Result<()> {
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        ensure!(
            cached.root == self.graph.root.path && cached.lease.root == self.cache_generation,
            "Copied tunnel source location or cache generation changed"
        );
        for source in &self.sources {
            let current = if remote_cache::looks_like_url(&source.path.to_string_lossy()) {
                cached
                    .loaded
                    .remote_documents
                    .get(&source.path.to_string_lossy().into_owned())
                    .map(|document| document.text.as_bytes().to_vec())
                    .ok_or_else(|| anyhow!("Copied tunnel remote source is unavailable"))?
            } else {
                spike_profile_files::read::read_file(&source.path)?
            };
            ensure!(
                current == source.original.as_bytes(),
                "Copied tunnel original source changed"
            );
        }
        for document in &self.graph.new_documents {
            ensure!(
                std::fs::symlink_metadata(&document.path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Copied tunnel destination already exists or is unavailable"
            );
        }
        preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        Ok(())
    }
}

/// Bind local and cached remote originals without fetching or writing. Native
/// node drafts and expanded candidate validation are separate subsequent steps.
#[doc(hidden)]
pub async fn prepare_cached_named_tunnel_copy_graph_sources(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    section: &LinkedProfileSection,
    new_name: &str,
    expected_binding: Option<&str>,
) -> Result<CachedNamedTunnelCopyGraphSources> {
    preview::validate_editor_section(&section.name, section.arg.as_deref())?;
    ensure!(
        path.is_absolute(),
        "Copied tunnel requires an absolute configuration path"
    );
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    validate_unlink_root(&cached.root, cache_dir, &cached.lease.root, installed_dir)?;
    let (original, sources) = include_source_documents(&cached)?;
    let root_source = &sources
        .iter()
        .find(|source| source.path == cached.root)
        .ok_or_else(|| anyhow!("Copied tunnel root source is unavailable"))?
        .original;
    let physical = profile::parse_str(
        root_source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Copied tunnel root source is invalid"))?;
    ensure!(
        !physical
            .meta
            .iter()
            .any(|meta| meta.key == "MANAGED-CONFIG"),
        "Convert the managed configuration before copying a tunnel in place"
    );
    let folder = cached
        .root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let id = format!("{:032x}", rand::random::<u128>());
    let destinations = sources
        .iter()
        .filter(|source| source.path != cached.root)
        .enumerate()
        .map(|(index, source)| {
            (
                source.path.clone(),
                folder.join(format!("spike-tunnel-{id}-{index}.dconf")),
            )
        })
        .collect();
    let mut graph = crate::unlink::materialize::plan_copied_named_tunnel_graph(
        &cached.root,
        &sources,
        section,
        new_name,
        &destinations,
    )?;
    let mut module_documents = BTreeSet::new();
    if section.name == "WireGuard" {
        let modules = preview::prepare_bound_editor_modules(original, &cached.root, installed_dir)?;
        for (index, declaration) in modules.sources.into_iter().enumerate() {
            let text = String::from_utf8(spike_profile_files::read::read_file(
                &declaration.source.path,
            )?)?;
            let expanded = profile::expand_module_source_arguments(
                &text,
                &declaration.source.path,
                &ParseOptions::default(),
                &declaration.arguments,
            )
            .map_err(|_| anyhow!("Copy module arguments are unavailable"))?;
            let physical = profile::parse_str(
                &expanded,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Copy module source is invalid"))?;
            let loaded = profile::parse_module_source_with_arguments(
                &text,
                &declaration.source.path,
                &ParseOptions::default(),
                &declaration.arguments,
            )
            .map_err(|_| anyhow!("Copy module source is invalid"))?;
            if !physical
                .sections_named(&section.name)
                .any(|block| block.arg == section.arg)
            {
                ensure!(
                    !loaded
                        .sections_named(&section.name)
                        .any(|block| block.arg == section.arg),
                    "Copy module requires a detached named declaration graph"
                );
                continue;
            }
            let destination = folder.join(format!("spike-tunnel-{id}-module-{index}.sgmodule"));
            if physical
                .sections_named(&section.name)
                .filter(|block| block.arg == section.arg)
                .flat_map(|block| &block.entries)
                .any(|entry| matches!(entry, profile::Entry::Include { .. }))
            {
                let mut documents = vec![PolicyFileEdit {
                    path: declaration.source.path.clone(),
                    original: expanded.clone(),
                    source: expanded,
                }];
                for path in loaded
                    .expanded_includes
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                {
                    let original = String::from_utf8(spike_profile_files::read::read_file(&path)?)?;
                    documents.push(PolicyFileEdit {
                        path,
                        source: original.clone(),
                        original,
                    });
                }
                let references = crate::unlink::materialize::resolve_section_graph_references(
                    &declaration.source.path,
                    &documents,
                    section,
                )?;
                let destinations = documents
                    .iter()
                    .filter(|document| document.path != declaration.source.path)
                    .enumerate()
                    .map(|(dependency, document)| {
                        (
                            document.path.clone(),
                            folder.join(format!(
                                "spike-tunnel-{id}-module-{index}-{dependency}.dconf"
                            )),
                        )
                    })
                    .collect();
                let copied = profile::plan_named_tunnel_module_copy_graph(
                    &declaration.source.path,
                    &destination,
                    section,
                    new_name,
                    &documents,
                    &references,
                    &destinations,
                )
                .map_err(anyhow::Error::msg)?;
                module_documents.extend(copied.iter().map(|document| document.path.clone()));
                graph.new_documents.extend(copied);
                continue;
            }
            let source = profile::copy_wireguard_profile_fragment(
                &expanded,
                section
                    .arg
                    .as_deref()
                    .ok_or_else(|| anyhow!("Copy section name is unavailable"))?,
                new_name,
            )
            .map_err(|_| anyhow!("Copy module requires a detached named declaration graph"))?;
            module_documents.insert(destination.clone());
            graph
                .new_documents
                .push(profile::PlannedLinkedSectionDocument {
                    origin: declaration.source.path,
                    path: destination,
                    source,
                });
        }
    }
    ensure!(
        graph.new_documents.len() < 128
            && graph
                .new_documents
                .iter()
                .all(|document| document.source.len() <= 8 * 1024 * 1024)
            && graph
                .new_documents
                .iter()
                .fold(graph.root.source.len(), |size, document| size
                    .saturating_add(document.source.len()))
                <= 32 * 1024 * 1024,
        "Copied tunnel graph exceeds the document limits"
    );
    let prepared = CachedNamedTunnelCopyGraphSources {
        requested_path: path.into(),
        cache_dir: cache_dir.into(),
        installed_dir: installed_dir.map(Path::to_path_buf),
        binding: cached.binding.clone(),
        cache_generation: cached.lease.root.clone(),
        section: section.clone(),
        new_name: new_name.into(),
        sources,
        module_documents,
        graph,
    };
    prepared.verify_sources().await?;
    Ok(prepared)
}
