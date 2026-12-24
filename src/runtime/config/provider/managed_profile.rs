//! Crash-safe activation of a downloaded managed profile.
//!
//! A download is validated from a candidate file next to the profile; the
//! previous text is journaled until the reload succeeds, so startup can finish
//! or undo an update interrupted by a crash.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub(crate) struct ManagedProfileCandidate {
    pub(crate) path: PathBuf,
}

impl ManagedProfileCandidate {
    pub(crate) fn new(base_dir: &Path) -> Self {
        Self {
            path: base_dir.join(format!(
                ".managed-profile-candidate-{}-{:016x}.conf",
                std::process::id(),
                rand::random::<u64>()
            )),
        }
    }
}

impl Drop for ManagedProfileCandidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

const MANAGED_CANDIDATE_PREFIX: &str = ".managed-profile-candidate-";

/// Candidates left by a process that died during validation.
pub(crate) fn remove_stale_managed_candidates(base_dir: &Path) {
    let _ = crate::atomic_file::cleanup_stale_temps(base_dir, MANAGED_CANDIDATE_PREFIX, ".conf");
}

/// Previous profile text kept while a downloaded managed profile is being
/// activated, so a crash between the root write and activation can be undone.
pub(crate) fn managed_rollback_path(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("profile.conf");
    dest.with_file_name(format!(".{name}.managed-rollback"))
}

/// Finish a managed update interrupted by a crash. The update counts as
/// activated only when the published cache holds the same text as the root
/// file; otherwise the previous text is restored.
pub(crate) async fn recover_interrupted_managed_update(
    profile_path: &Path,
    cache_dir: &Path,
) -> Result<()> {
    if let Some(base_dir) = profile_path.parent() {
        remove_stale_managed_candidates(base_dir);
    }
    let journal = managed_rollback_path(profile_path);
    let previous = match std::fs::read_to_string(&journal) {
        Ok(previous) => previous,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", journal.display()));
        }
    };
    let current = std::fs::read(profile_path).ok();
    let activated = match (
        &current,
        crate::profile::ManagedConfig::from_profile_text(&previous),
    ) {
        (Some(current), Ok(managed)) => {
            let lease = crate::runtime::provider::cache_generation::CacheRead::open(cache_dir)
                .await
                .context("open published cache")?;
            let published = crate::runtime::provider::remote_cache::cache_file(
                &lease.root,
                "managed-profile",
                &managed.url,
            );
            std::fs::read(published).is_ok_and(|published| &published == current)
        }
        _ => false,
    };
    if activated {
        tracing::info!(path = %profile_path.display(), "managed profile update was activated before exit");
    } else {
        crate::profile::ManagedConfig::replace_profile_text(profile_path, &previous)
            .with_context(|| format!("restore {}", profile_path.display()))?;
        tracing::warn!(
            path = %profile_path.display(),
            "restored the previous managed profile after an interrupted update"
        );
    }
    std::fs::remove_file(&journal).with_context(|| format!("remove {}", journal.display()))
}

#[cfg(test)]
mod managed_profile_candidate_tests {
    use super::ManagedProfileCandidate;
    use crate::profile::ManagedConfig;

    const SOURCE: &str =
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule]\nFINAL,DIRECT\n";

    #[test]
    fn completed_managed_candidate_is_removed_without_touching_neighbor_files() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let neighbor = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        assert!(ManagedConfig::apply_downloaded_text(&candidate.path, SOURCE).unwrap());
        assert!(ManagedConfig::apply_downloaded_text(&neighbor.path, SOURCE).unwrap());
        drop(candidate);
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&neighbor.path).unwrap(), SOURCE);
    }

    #[test]
    fn rejected_managed_candidate_leaves_no_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        assert!(
            ManagedConfig::apply_downloaded_text(&candidate.path, "#!MANAGED-CONFIG invalid\n")
                .is_err()
        );
        drop(candidate);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn cancelled_managed_candidate_validation_removes_staged_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        let (ready, staged) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            assert!(ManagedConfig::apply_downloaded_text(&candidate.path, SOURCE).unwrap());
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(candidate);
        });
        staged.await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SOURCE);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!path.exists());
    }

    fn recovery_fixture(
        name: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "spike-managed-recovery-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        (
            root.clone(),
            profiles.join("managed.conf"),
            root.join("cache"),
        )
    }

    const UPDATED: &str =
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule]\nFINAL,REJECT\n";

    #[tokio::test]
    async fn interrupted_update_without_published_cache_restores_previous_text() {
        let (root, profile, cache) = recovery_fixture("restore");
        std::fs::write(&profile, UPDATED).unwrap();
        let journal = super::managed_rollback_path(&profile);
        std::fs::write(&journal, SOURCE).unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&profile).unwrap(), SOURCE);
        assert!(!journal.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn interrupted_update_with_published_cache_keeps_new_text() {
        let (root, profile, cache) = recovery_fixture("keep");
        std::fs::write(&profile, UPDATED).unwrap();
        let journal = super::managed_rollback_path(&profile);
        std::fs::write(&journal, SOURCE).unwrap();
        let published = crate::runtime::provider::remote_cache::cache_file(
            &cache,
            "managed-profile",
            "https://profiles.example.test/managed",
        );
        std::fs::create_dir_all(published.parent().unwrap()).unwrap();
        std::fs::write(&published, UPDATED).unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&profile).unwrap(), UPDATED);
        assert!(!journal.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_removes_only_stale_candidates() {
        let (root, profile, cache) = recovery_fixture("candidates");
        std::fs::write(&profile, SOURCE).unwrap();
        let base = profile.parent().unwrap();
        let stale = base.join(".managed-profile-candidate-1-0000000000000001.conf");
        let fresh = base.join(".managed-profile-candidate-1-0000000000000002.conf");
        let unrelated = base.join("other.conf");
        for path in [&stale, &fresh, &unrelated] {
            std::fs::write(path, SOURCE).unwrap();
        }
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            // Older than any staleness threshold; the fresh candidate keeps its write time.
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert!(!stale.exists());
        assert!(fresh.exists());
        assert!(unrelated.exists());
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), SOURCE);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_managed_candidate_validation_removes_written_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        let malformed = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule\n";
        assert!(ManagedConfig::apply_downloaded_text(&candidate.path, malformed).unwrap());
        assert!(
            crate::profile::parse_str(
                &std::fs::read_to_string(&candidate.path).unwrap(),
                &crate::profile::ParseOptions::default(),
            )
            .is_err()
        );
        drop(candidate);
        assert!(!path.exists());
    }
}
