//! Physical source guards shared by configuration draft publishers.
//! These checks do not authorize edits or replace full namespace validation.

use super::profile_file_management::{ProfileFileFingerprint, fingerprint};
use crate::profile::PolicyFileEdit;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSourceTarget {
    pub path: PathBuf,
    pub target: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedProfileSource {
    pub path: PathBuf,
    pub identity: [u64; 2],
}

pub enum ProfileSourceEditPhase<'a> {
    Original,
    Published(&'a [PublishedProfileSource]),
    Restored(&'a [PublishedProfileSource]),
}

/// Verify all physical dependencies and logical targets. Only changed documents
/// may acquire identities recorded by the caller's publication or rollback.
/// A successful check does not make multi-file writes atomic.
pub fn verify_profile_source_edit(
    documents: &[PolicyFileEdit],
    fingerprints: &[ProfileFileFingerprint],
    source_targets: &[ProfileSourceTarget],
    phase: ProfileSourceEditPhase<'_>,
) -> Result<()> {
    ensure!(
        !documents.is_empty()
            && documents.len() <= 256
            && fingerprints.len() <= 1024
            && source_targets.len() == fingerprints.len()
            && documents
                .iter()
                .try_fold(0usize, |total, document| {
                    total
                        .checked_add(document.original.len())?
                        .checked_add(document.source.len())
                })
                .is_some_and(
                    |total| total <= 2 * crate::profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES
                ),
        "Configuration publication plan exceeds the limit"
    );
    let document_count = documents.len();
    let target_count = source_targets.len();
    let fingerprint_count = fingerprints.len();
    let documents: BTreeMap<_, _> = documents.iter().map(|doc| (&doc.path, doc)).collect();
    let targets: BTreeMap<_, _> = source_targets
        .iter()
        .map(|source| (&source.path, &source.target))
        .collect();
    let fingerprints: BTreeMap<_, _> = fingerprints.iter().map(|file| (&file.path, file)).collect();
    ensure!(
        documents.len() == document_count
            && targets.len() == target_count
            && fingerprints.len() == fingerprint_count
            && targets.keys().eq(fingerprints.keys()),
        "Configuration publication plan has duplicate or missing sources"
    );
    ensure!(
        source_targets
            .iter()
            .all(|source| source.path.is_absolute() && source.target.is_absolute()),
        "Configuration publication paths must be absolute"
    );
    for document in documents.values() {
        let original = fingerprints
            .get(&document.path)
            .ok_or_else(|| anyhow!("Configuration document fingerprint is missing"))?;
        ensure!(
            document.path.is_absolute()
                && targets.get(&document.path) == Some(&&document.path)
                && original.sha256 == hex::encode(Sha256::digest(document.original.as_bytes())),
            "Configuration document precondition does not match its source"
        );
    }
    let changed: BTreeSet<_> = documents
        .values()
        .filter(|document| document.original != document.source)
        .map(|document| &document.path)
        .collect();
    let (published, restored) = match phase {
        ProfileSourceEditPhase::Original => (None, false),
        ProfileSourceEditPhase::Published(identities) => (Some(identities), false),
        ProfileSourceEditPhase::Restored(identities) => (Some(identities), true),
    };
    let identities: BTreeMap<_, _> = published
        .unwrap_or_default()
        .iter()
        .map(|source| (&source.path, source.identity))
        .collect();
    if let Some(published) = published {
        ensure!(
            identities.len() == published.len()
                && identities.keys().copied().eq(changed.iter().copied()),
            "Published configuration identities do not match the changed documents"
        );
    }
    recheck_targets(source_targets)?;
    for original in fingerprints.values() {
        let mut expected = (*original).clone();
        let target = targets[&original.path];
        if published.is_some()
            && let Some(document) = documents.get(target)
            && document.original != document.source
        {
            if !restored {
                expected.sha256 = hex::encode(Sha256::digest(document.source.as_bytes()));
            }
            expected.identity = Some(identities[target]);
        }
        ensure!(
            fingerprint(&expected.path, None)
                .map_err(|_| anyhow!("Configuration source is unavailable"))?
                == expected,
            "Configuration source identity or contents changed during publication"
        );
    }
    recheck_targets(source_targets)?;
    Ok(())
}

pub(in crate::runtime) fn recheck_targets(targets: &[ProfileSourceTarget]) -> Result<()> {
    for source in targets {
        ensure!(
            source.path.canonicalize().ok().as_ref() == Some(&source.target),
            "Configuration source path changed; reopen the editor"
        );
    }
    Ok(())
}
