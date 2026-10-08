//! Guarded cache preparation for a separately created managed editing layer.

use super::*;
use crate::runtime::provider::cache_generation::CacheGeneration;

pub(super) fn write_include_seed(
    directory: &Path,
    url: &str,
    source: &str,
    modified: std::time::SystemTime,
) -> Result<()> {
    let target = remote_cache::cache_file(directory, "include", url);
    std::fs::create_dir_all(
        target
            .parent()
            .ok_or_else(|| anyhow!("Managed cache has no parent"))?,
    )?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&target)?;
    std::io::Write::write_all(&mut file, source.as_bytes())?;
    file.set_modified(modified)?;
    file.sync_all()?;
    Ok(())
}

enum Stage {
    Existing(CacheRead),
    Successor(CacheGeneration),
}

impl Stage {
    fn directory(&self) -> &Path {
        match self {
            Self::Existing(reader) => &reader.root,
            Self::Successor(generation) => generation.directory(),
        }
    }
}

/// Dropping an uncommitted preparation discards only its private cache stage.
/// The caller owns the candidate file; this object never writes or deletes it.
pub struct PreparedManagedLinkedCache<'a> {
    plan: &'a CachedManagedLinkedCopyPlan,
    candidate: super::super::profile_file_management::ProfileFileFingerprint,
    candidate_requested_path: PathBuf,
    stage: Stage,
    old_upstream: BTreeMap<PathBuf, Option<String>>,
    staged_inputs: BTreeMap<PathBuf, Option<String>>,
    original_binding: String,
    candidate_binding: String,
}

/// A successful cache handoff, not a file-publication or runtime receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedLinkedCacheReceipt {
    original_binding: String,
    candidate_binding: String,
    cache_changed: bool,
}

impl ManagedLinkedCacheReceipt {
    pub(super) fn new(
        original_binding: String,
        candidate_binding: String,
        cache_changed: bool,
    ) -> Self {
        Self {
            original_binding,
            candidate_binding,
            cache_changed,
        }
    }

    pub fn original_binding(&self) -> &str {
        &self.original_binding
    }

    pub fn candidate_binding(&self) -> &str {
        &self.candidate_binding
    }

    pub fn cache_changed(&self) -> bool {
        self.cache_changed
    }
}

fn verify_inputs(
    plan: &CachedManagedLinkedCopyPlan,
    candidate: &super::super::profile_file_management::ProfileFileFingerprint,
) -> Result<()> {
    ensure!(
        plan.requested_path.canonicalize()? == plan.root_fingerprint.path
            && super::super::profile_file_management::fingerprint(
                &plan.root_fingerprint.path,
                None
            )? == plan.root_fingerprint
            && std::fs::symlink_metadata(&candidate.path)?.is_file()
            && super::super::profile_file_management::fingerprint(&candidate.path, None)?
                == *candidate,
        "Managed conversion file identity or contents changed"
    );
    ensure!(
        dependency_fingerprints(&plan.dependencies.keys().cloned().collect())? == plan.dependencies,
        "Managed conversion dependencies changed"
    );
    Ok(())
}

/// Prepare cache bindings for an exact same-folder candidate already created
/// by the native publisher. Existing upstream bytes are never overwritten.
pub async fn prepare_cached_managed_linked_cache<'a>(
    plan: &'a CachedManagedLinkedCopyPlan,
    candidate_path: &Path,
    candidate_identity: [u64; 2],
) -> Result<PreparedManagedLinkedCache<'a>> {
    verify_cached_managed_linked_copy(plan).await?;
    ensure!(
        candidate_path.is_absolute() && std::fs::symlink_metadata(candidate_path)?.is_file(),
        "Managed conversion requires a regular candidate"
    );
    let path = candidate_path.canonicalize()?;
    ensure!(
        path != plan.root_fingerprint.path && path.parent() == plan.root_fingerprint.path.parent(),
        "Managed conversion requires a distinct candidate in the original folder"
    );
    let candidate =
        super::super::profile_file_management::fingerprint(&path, Some(plan.source.as_bytes()))?;
    ensure!(
        candidate.identity == Some(candidate_identity),
        "Managed conversion candidate identity changed"
    );
    let parsed = profile::parse_file(
        &plan.root_fingerprint.path,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Managed original is invalid"))?;
    let managed = profile::ManagedConfig::from_profile(&parsed)
        .ok()
        .flatten()
        .ok_or_else(|| anyhow!("Original configuration is not managed"))?;
    let upstream = profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
    let reader = CacheRead::open(&plan.cache_dir).await?;
    ensure!(
        reader.root == plan.cache_generation,
        "Managed cache generation changed"
    );
    let old_target = remote_cache::cache_file(&reader.root, "include", &upstream);
    let old_upstream = if plan.selected.is_empty() {
        BTreeMap::new()
    } else {
        match std::fs::symlink_metadata(&old_target) {
            Ok(metadata) => ensure!(
                metadata.is_file(),
                "Managed upstream cache is not a regular file"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        dependency_fingerprints(&BTreeSet::from([old_target.clone()]))?
    };
    let stage = if plan.selected.is_empty() || old_upstream[&old_target].is_some() {
        Stage::Existing(reader)
    } else {
        drop(reader);
        let generation = CacheGeneration::begin(&plan.cache_dir).await?;
        generation.verify_source()?;
        ensure!(
            generation.source_directory() == plan.cache_generation,
            "Managed cache generation changed"
        );
        verify_inputs(plan, &candidate)?;
        ensure!(
            dependency_fingerprints(&old_upstream.keys().cloned().collect())? == old_upstream,
            "Managed upstream cache changed during preparation"
        );
        write_include_seed(
            generation.directory(),
            &upstream,
            &plan.upstream_seed,
            std::fs::metadata(&plan.root_fingerprint.path)?.modified()?,
        )?;
        Stage::Successor(generation)
    };
    // Validation uses the private stage directly, never the legacy root while
    // holding its writer lock. The original is rebound without changing it.
    let original = preview::validate_cached_document(
        &plan.requested_path,
        stage.directory(),
        plan.installed_dir.as_deref(),
        None,
    )
    .await?;
    ensure!(original["valid"] == true, "Managed original is invalid");
    let rebound = plan_cached_managed_linked_copy(
        &plan.requested_path,
        stage.directory(),
        plan.installed_dir.as_deref(),
        &plan.selected,
        &plan.editable,
        original["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Original binding is missing"))?,
    )
    .await?;
    ensure!(
        rebound.root_fingerprint == plan.root_fingerprint
            && rebound.source == plan.source
            && rebound.upstream_seed == plan.upstream_seed
            && rebound.expanded_rule_digest == plan.expanded_rule_digest,
        "Managed materialization changed during cache preparation"
    );
    let checked = preview::validate_cached_document(
        &candidate.path,
        stage.directory(),
        plan.installed_dir.as_deref(),
        None,
    )
    .await?;
    ensure!(checked["valid"] == true, "Linked configuration is invalid");
    let loaded = preview::load_cached_sources(
        &candidate.path,
        stage.directory(),
        plan.installed_dir.as_deref(),
        checked["binding"].as_str(),
    )
    .await?;
    let mut paths: BTreeSet<_> = preview::input_fingerprints(
        &loaded.loaded.profile,
        &loaded.root,
        &loaded.lease.root,
        plan.installed_dir.as_deref(),
    )?
    .into_keys()
    .map(|path| dependency_path(&path, &loaded.lease.root))
    .collect();
    paths.extend(rebound.dependencies.into_keys());
    paths.insert(candidate.path.clone());
    let prepared = PreparedManagedLinkedCache {
        plan,
        candidate,
        candidate_requested_path: candidate_path.into(),
        stage,
        old_upstream,
        staged_inputs: dependency_fingerprints(&paths)?,
        original_binding: original["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Original binding is missing"))?
            .into(),
        candidate_binding: checked["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Candidate binding is missing"))?
            .into(),
    };
    prepared.verify().await?;
    Ok(prepared)
}

impl PreparedManagedLinkedCache<'_> {
    async fn verify(&self) -> Result<()> {
        match &self.stage {
            Stage::Existing(reader) => ensure!(
                CacheRead::open(&self.plan.cache_dir).await?.root == reader.root,
                "Managed cache generation changed"
            ),
            Stage::Successor(generation) => generation.verify_source()?,
        }
        preview::validate_cached_document(
            &self.plan.requested_path,
            self.stage.directory(),
            self.plan.installed_dir.as_deref(),
            Some(&self.original_binding),
        )
        .await?;
        preview::validate_cached_document(
            &self.candidate.path,
            self.stage.directory(),
            self.plan.installed_dir.as_deref(),
            Some(&self.candidate_binding),
        )
        .await?;
        self.verify_files()
    }

    fn verify_files(&self) -> Result<()> {
        ensure!(
            self.candidate_requested_path.canonicalize()? == self.candidate.path
                && std::fs::symlink_metadata(&self.candidate_requested_path)?.is_file(),
            "Managed candidate location changed"
        );
        verify_inputs(self.plan, &self.candidate)?;
        ensure!(
            dependency_fingerprints(&self.old_upstream.keys().cloned().collect())?
                == self.old_upstream
                && dependency_fingerprints(&self.staged_inputs.keys().cloned().collect())?
                    == self.staged_inputs,
            "Managed cache inputs changed during preparation"
        );
        if let Stage::Successor(generation) = &self.stage {
            generation.verify_source()?;
            for (path, expected) in &self.plan.dependencies {
                let Ok(relative) = path.strip_prefix(&self.plan.cache_generation) else {
                    continue;
                };
                let successor = generation.directory().join(relative);
                if expected.is_some() {
                    ensure!(
                        super::super::profile_import::read_file(path)?
                            == super::super::profile_import::read_file(&successor)?,
                        "Copied managed cache input changed"
                    );
                } else {
                    ensure!(
                        !successor.try_exists()?,
                        "Missing managed cache input appeared"
                    );
                }
            }
        }
        Ok(())
    }

    /// Cache publication only. The native caller still owns file guards,
    /// post-handoff validation, candidate cleanup, and any runtime activation.
    pub async fn commit(self) -> Result<ManagedLinkedCacheReceipt> {
        self.verify().await?;
        let cache_changed = matches!(&self.stage, Stage::Successor(_));
        if let Stage::Successor(generation) = &self.stage {
            generation.prepare_commit()?;
            self.verify_files()?;
            generation.commit()?;
        }
        Ok(ManagedLinkedCacheReceipt {
            original_binding: self.original_binding,
            candidate_binding: self.candidate_binding,
            cache_changed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Fixture {
        root: PathBuf,
        original: PathBuf,
        candidate: PathBuf,
        leaf: PathBuf,
        cache: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .join(format!("spike-managed-cache-{:x}", rand::random::<u64>()));
            std::fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let original = root.join("Original.conf");
            let candidate = root.join("Linked.conf");
            let leaf = root.join("Leaf.conf");
            let cache = root.join("cache");
            std::fs::create_dir(&cache).unwrap();
            std::fs::write(&original, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include Leaf.conf\n[Rule]\n#!include Leaf.conf\n").unwrap();
            std::fs::write(
                &leaf,
                "[Proxy]\n# retained\nOne = direct\n[Rule]\nFINAL,One\n",
            )
            .unwrap();
            Self {
                root,
                original,
                candidate,
                leaf,
                cache,
            }
        }

        async fn plan(&self, selected: &[&str]) -> CachedManagedLinkedCopyPlan {
            let checked =
                preview::validate_cached_document(&self.original, &self.cache, None, None)
                    .await
                    .unwrap();
            let selected: Vec<_> = selected
                .iter()
                .map(|name| LinkedProfileSection {
                    name: (*name).into(),
                    arg: None,
                })
                .collect();
            let editable = [LinkedProfileSection {
                name: "General".into(),
                arg: None,
            }];
            plan_cached_managed_linked_copy(
                &self.original,
                &self.cache,
                None,
                &selected,
                &editable,
                checked["binding"].as_str().unwrap(),
            )
            .await
            .unwrap()
        }

        fn create(&self, plan: &CachedManagedLinkedCopyPlan) -> [u64; 2] {
            std::fs::write(&self.candidate, plan.source()).unwrap();
            super::super::super::profile_file_management::file_identity(
                &std::fs::metadata(&self.candidate).unwrap(),
            )
            .unwrap()
        }

        fn upstream(&self) -> PathBuf {
            remote_cache::cache_file(
                &self.cache,
                "include",
                "https://profiles.example.test/managed",
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[tokio::test]
    async fn missing_managed_cache_commits_seed_and_both_bindings_without_legacy_self_lock() {
        let fixture = Fixture::new();
        let plan = fixture.plan(&["Proxy", "Rule"]).await;
        let identity = fixture.create(&plan);
        let before = std::fs::read(&fixture.original).unwrap();
        let prepared = tokio::time::timeout(
            Duration::from_secs(3),
            prepare_cached_managed_linked_cache(&plan, &fixture.candidate, identity),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert!(!fixture.upstream().exists());
        let receipt = tokio::time::timeout(Duration::from_secs(3), prepared.commit())
            .await
            .unwrap()
            .unwrap();
        assert!(receipt.cache_changed());
        let current = CacheRead::open(&fixture.cache).await.unwrap();
        assert_ne!(current.root, fixture.cache);
        let seed = remote_cache::cache_file(
            &current.root,
            "include",
            "https://profiles.example.test/managed",
        );
        assert_eq!(
            std::fs::read_to_string(&seed).unwrap(),
            plan.upstream_seed()
        );
        assert!(!plan.upstream_seed().contains("#!include"));
        assert_eq!(
            std::fs::metadata(&seed).unwrap().modified().unwrap(),
            std::fs::metadata(&fixture.original)
                .unwrap()
                .modified()
                .unwrap()
        );
        preview::validate_cached_document(
            &fixture.original,
            &fixture.cache,
            None,
            Some(receipt.original_binding()),
        )
        .await
        .unwrap();
        preview::validate_cached_document(
            &fixture.candidate,
            &fixture.cache,
            None,
            Some(receipt.candidate_binding()),
        )
        .await
        .unwrap();
        assert_ne!(receipt.original_binding(), plan.binding);
        assert_eq!(std::fs::read(&fixture.original).unwrap(), before);
        assert_eq!(
            std::fs::read_to_string(&fixture.candidate).unwrap(),
            plan.source()
        );
    }

    #[tokio::test]
    async fn existing_managed_cache_is_retained_and_independent_copy_does_not_create_cache() {
        let fixture = Fixture::new();
        let upstream = fixture.upstream();
        std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
        let latest = "[Proxy]\nTwo = reject\n[Rule]\nFINAL,Two\n";
        std::fs::write(&upstream, latest).unwrap();
        let modified = std::fs::metadata(&upstream).unwrap().modified().unwrap();
        let plan = fixture.plan(&["Proxy", "Rule"]).await;
        let identity = fixture.create(&plan);
        let receipt = prepare_cached_managed_linked_cache(&plan, &fixture.candidate, identity)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(!receipt.cache_changed());
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert_eq!(std::fs::read_to_string(&upstream).unwrap(), latest);
        assert_eq!(
            std::fs::metadata(&upstream).unwrap().modified().unwrap(),
            modified
        );
        preview::validate_cached_document(
            &fixture.original,
            &fixture.cache,
            None,
            Some(receipt.original_binding()),
        )
        .await
        .unwrap();
        preview::validate_cached_document(
            &fixture.candidate,
            &fixture.cache,
            None,
            Some(receipt.candidate_binding()),
        )
        .await
        .unwrap();
        let plan = fixture.plan(&[]).await;
        let identity = fixture.create(&plan);
        std::fs::remove_file(&upstream).unwrap();
        let receipt = prepare_cached_managed_linked_cache(&plan, &fixture.candidate, identity)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(!receipt.cache_changed());
        assert!(!upstream.exists());
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert!(
            !std::fs::read_to_string(&fixture.candidate)
                .unwrap()
                .contains("#!include")
        );
    }

    #[tokio::test]
    async fn abandoned_or_changed_preparation_removes_only_private_stage() {
        let fixture = Fixture::new();
        let original = std::fs::read(&fixture.original).unwrap();
        for change in ["drop", "candidate", "leaf", "upstream"] {
            let plan = fixture.plan(&["Proxy", "Rule"]).await;
            let identity = fixture.create(&plan);
            let prepared = prepare_cached_managed_linked_cache(&plan, &fixture.candidate, identity)
                .await
                .unwrap();
            let stage = prepared.stage.directory().to_path_buf();
            assert!(stage.exists());
            match change {
                "drop" => drop(prepared),
                "candidate" => {
                    std::fs::write(&fixture.candidate, "# external candidate\n").unwrap();
                    assert!(prepared.commit().await.is_err());
                    assert_eq!(
                        std::fs::read_to_string(&fixture.candidate).unwrap(),
                        "# external candidate\n"
                    );
                }
                "leaf" => {
                    let replacement = fixture.root.join("Replacement.conf");
                    let bytes = std::fs::read(&fixture.leaf).unwrap();
                    std::fs::write(&replacement, &bytes).unwrap();
                    std::fs::rename(&replacement, &fixture.leaf).unwrap();
                    assert!(prepared.commit().await.is_err());
                    assert_eq!(std::fs::read(&fixture.leaf).unwrap(), bytes);
                }
                "upstream" => {
                    let target = fixture.upstream();
                    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                    std::fs::write(&target, "# external cache\n").unwrap();
                    assert!(prepared.commit().await.is_err());
                    assert_eq!(
                        std::fs::read_to_string(target).unwrap(),
                        "# external cache\n"
                    );
                }
                _ => unreachable!(),
            }
            assert!(!stage.exists());
            assert!(!fixture.cache.join("remote-cache.json").exists());
            assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
        }
    }

    #[tokio::test]
    async fn invalid_existing_cache_and_wrong_candidate_identity_are_not_adopted() {
        let fixture = Fixture::new();
        let target = fixture.upstream();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "[invalid\n").unwrap();
        let plan = fixture.plan(&["Proxy", "Rule"]).await;
        let identity = fixture.create(&plan);
        assert!(
            prepare_cached_managed_linked_cache(&plan, &fixture.candidate, [0, 0])
                .await
                .is_err()
        );
        assert!(
            prepare_cached_managed_linked_cache(&plan, &fixture.candidate, identity)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(target).unwrap(), "[invalid\n");
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert_eq!(
            std::fs::read_to_string(&fixture.candidate).unwrap(),
            plan.source()
        );
    }
}
