//! Physical phase guards for an immutable, validated named-tunnel copy batch.

use super::*;
use crate::runtime::editor::profile_file_management::{ProfileFileFingerprint, fingerprint};
use crate::runtime::editor::profile_source_edit::{
    ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource, verify_profile_source_edit,
};
use std::sync::Arc;

/// A validated copy draft retained with its original inputs. This does not
/// publish files, authorize identity publication, or approve runtime activation.
#[doc(hidden)]
pub struct PreparedNamedTunnelCopySave {
    origin: Arc<CachedNamedTunnelCopyGraphSources>,
    proxy_path: PathBuf,
    plan: crate::runtime::editor::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan,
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

#[derive(Serialize)]
pub(crate) struct CopyReplacementFilePlan<'a> {
    edit: &'a crate::runtime::editor::named_tunnel_proxy_editor::NamedTunnelProxyEditPlan,
    candidate_sha256: &'a str,
    fingerprints: &'a [ProfileFileFingerprint],
    source_targets: &'a [ProfileSourceTarget],
}

impl crate::runtime::outbound::tailscale::publication::files::FilePlan
    for CopyReplacementFilePlan<'_>
{
    fn documents(&self) -> &[profile::PolicyFileEdit] {
        &self.edit.documents
    }

    fn fingerprints(&self) -> &[ProfileFileFingerprint] {
        self.fingerprints
    }

    fn source_targets(&self) -> &[ProfileSourceTarget] {
        self.source_targets
    }
}

impl CachedNamedTunnelCopyGraphSources {
    /// Freeze the final candidate before entering a multi-file transaction.
    pub async fn prepare_node_save(
        self: Arc<Self>,
        draft: crate::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<PreparedNamedTunnelCopySave> {
        let proxy_path = draft.proxy_path.canonicalize()?;
        let (plan, candidate) = self.validate_node_draft_candidate(draft).await?;
        self.prepare_save_plan(proxy_path, plan, candidate, Vec::new())
            .await
    }

    pub async fn prepare_node_keystore_save(
        self: Arc<Self>,
        draft: crate::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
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
        plan: crate::runtime::editor::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan,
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
        &self.candidate_namespace().profile
    }

    pub(crate) fn candidate_namespace(&self) -> &remote_include::ProfileWithDocuments {
        &self.candidate
    }

    pub(crate) fn profile_path(&self) -> &Path {
        &self.origin.graph.root.path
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

    pub fn plan(
        &self,
    ) -> &crate::runtime::editor::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan {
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
