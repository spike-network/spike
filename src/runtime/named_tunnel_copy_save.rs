//! Physical phase guards for an immutable, validated named-tunnel copy batch.

use super::*;
use crate::runtime::profile_file_management::{ProfileFileFingerprint, fingerprint};
use crate::runtime::profile_source_edit::{
    ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource, verify_profile_source_edit,
};
use std::sync::Arc;

/// A validated copy draft retained with its original inputs. This does not
/// publish files, authorize identity publication, or approve runtime activation.
#[doc(hidden)]
pub struct PreparedNamedTunnelCopySave {
    origin: Arc<CachedNamedTunnelCopyGraphSources>,
    plan: crate::runtime::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan,
    fingerprints: Vec<ProfileFileFingerprint>,
    targets: Vec<ProfileSourceTarget>,
    dependencies: BTreeMap<PathBuf, Option<String>>,
}

impl CachedNamedTunnelCopyGraphSources {
    /// Freeze the final candidate before entering a multi-file transaction.
    pub async fn prepare_node_save(
        self: Arc<Self>,
        draft: crate::runtime::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<PreparedNamedTunnelCopySave> {
        let plan = self.validate_node_draft(draft).await?;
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
            origin: self,
            plan,
            fingerprints,
            targets,
            dependencies,
        };
        prepared.verify(ProfileSourceEditPhase::Original).await?;
        Ok(prepared)
    }
}

impl PreparedNamedTunnelCopySave {
    pub fn fingerprints(&self) -> &[ProfileFileFingerprint] {
        &self.fingerprints
    }

    pub fn plan(
        &self,
    ) -> &crate::runtime::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan {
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
