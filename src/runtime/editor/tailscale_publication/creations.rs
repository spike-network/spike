//! Physical proof for the new files of a frozen graph copy, not publication authority.

use super::files::{Candidate, EditorTailscaleCandidateFile};
use crate::runtime::editor::profile_source_edit::PublishedProfileSource;
use crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave;
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct SealedCreations {
    files: Vec<Candidate>,
}

impl SealedCreations {
    pub(crate) fn seal(
        plan: &PreparedNamedTunnelCopySave,
        inputs: &[EditorTailscaleCandidateFile],
    ) -> Result<Self> {
        ensure!(
            inputs.len() <= 256,
            "Creation candidate count exceeds the limit"
        );
        let expected: BTreeMap<_, _> = plan
            .plan()
            .new_documents
            .iter()
            .map(|document| (document.path.clone(), &document.source))
            .collect();
        let supplied: BTreeMap<_, _> = inputs
            .iter()
            .map(|input| (input.target.clone(), &input.path))
            .collect();
        ensure!(
            supplied.len() == inputs.len()
                && expected.len() == plan.plan().new_documents.len()
                && supplied.keys().eq(expected.keys()),
            "Creation candidates do not match the frozen plan"
        );
        let originals: BTreeSet<_> = plan
            .fingerprints()
            .iter()
            .filter_map(|source| source.identity)
            .collect();
        let original_paths: BTreeSet<_> = plan
            .plan()
            .edit
            .documents
            .iter()
            .map(|document| &document.path)
            .collect();
        let mut identities = BTreeSet::new();
        let mut files = Vec::new();
        for (target, path) in supplied {
            ensure!(
                !original_paths.contains(path),
                "Creation candidate aliases an original path"
            );
            let candidate = Candidate::seal_creation(&target, path, expected[&target])?;
            ensure!(
                !originals.contains(&candidate.inode()) && identities.insert(candidate.inode()),
                "Creation candidate aliases an original or another candidate"
            );
            files.push(candidate);
        }
        let sealed = Self { files };
        sealed.verify_staged()?;
        Ok(sealed)
    }

    pub(crate) fn verify_staged(&self) -> Result<()> {
        for file in &self.files {
            file.verify_creation_staged()?;
        }
        Ok(())
    }

    pub(crate) fn progress_count(&self) -> Result<usize> {
        self.files.iter().try_fold(0, |count, file| {
            Ok(count + usize::from(file.creation_is_published()?))
        })
    }

    pub(crate) fn verify_progress(&self) -> Result<bool> {
        let mut published = 0;
        for file in &self.files {
            if file.creation_is_published()? {
                file.verify_creation_published()?;
                published += 1;
            } else {
                file.verify_creation_staged()?;
            }
        }
        Ok(published == self.files.len())
    }

    pub(crate) fn checkpoint_guards(&self) -> Result<Vec<super::SealedCreationGuard>> {
        self.verify_staged()?;
        let guards = self
            .files
            .iter()
            .map(Candidate::creation_checkpoint)
            .collect::<Result<Vec<_>>>()?;
        self.verify_staged()?;
        Ok(guards)
    }

    pub(crate) fn verify_checkpoint(&self, guards: &[super::SealedCreationGuard]) -> Result<()> {
        ensure!(
            guards.len() == self.files.len(),
            "Creation checkpoint file set changed"
        );
        for (file, guard) in self.files.iter().zip(guards) {
            file.verify_creation_checkpoint(guard)?;
        }
        Ok(())
    }

    pub(crate) fn published_sources(&self) -> Result<Vec<PublishedProfileSource>> {
        self.files
            .iter()
            .map(Candidate::verify_creation_published)
            .collect()
    }

    pub(super) fn sync_published_sources(&self) -> Result<()> {
        self.published_sources()?;
        for file in &self.files {
            file.sync()?;
        }
        self.published_sources()?;
        Ok(())
    }

    pub(crate) fn verify_removed(&self) -> Result<()> {
        for file in &self.files {
            file.verify_creation_absent()?;
        }
        Ok(())
    }
}
