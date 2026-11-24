//! Separate local editing and remote seed graphs for managed conversion.

use super::checkpoint_storage::{VERSION as CHECKPOINT_VERSION, write_record};
use super::*;
use crate::runtime::provider::cache_generation::CacheGeneration;

/// Bound text preparation only. This does not authorize file/cache publication.
/// Serialized preparations contain private source text and still require phase verification.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedManagedProfileGraphPreparation {
    target: PathBuf,
    seed: CachedProfileSectionGraphPreparation,
    independent: Option<CachedProfileSectionGraphPreparation>,
    source: String,
    upstream_seed: String,
    seed_documents: Vec<profile::PlannedLinkedSectionDocument>,
    candidate_digest: String,
    candidate_conditions: String,
    has_synchronized_sections: bool,
}

impl CachedManagedProfileGraphPreparation {
    #[cfg(any(unix, windows))]
    pub(super) fn cache_directory(&self) -> &Path {
        &self.seed.cache_dir
    }

    #[cfg(any(unix, windows))]
    pub(super) fn original_cache_generation(&self) -> &Path {
        &self.seed.cache_generation
    }

    pub fn target(&self) -> &Path {
        &self.target
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn creations(&self) -> &[profile::PlannedLinkedSectionDocument] {
        self.independent
            .as_ref()
            .map_or(&[], |plan| plan.graph.new_documents.as_slice())
    }

    pub fn upstream_seed(&self) -> &str {
        &self.upstream_seed
    }

    /// Paths are virtual remote URLs, not native filesystem destinations.
    pub fn seed_documents(&self) -> &[profile::PlannedLinkedSectionDocument] {
        &self.seed_documents
    }
}

/// Prepare independent physical copies and a separate upstream seed graph.
/// The existing managed save/cache APIs do not publish this preparation yet.
pub async fn prepare_cached_managed_profile_graph(
    request: &CachedManagedLinkedCopyRequest,
    target: &Path,
) -> Result<CachedManagedProfileGraphPreparation> {
    ensure!(
        request.path.is_absolute()
            && request.sections.len() <= 128
            && request.editable_sections.len() <= 128,
        "Managed graph requires bounded sections and an absolute path"
    );
    let checked = preview::validate_cached_document(
        &request.path,
        &request.cache_dir,
        request.installed_dir.as_deref(),
        Some(&request.expected_binding),
    )
    .await?;
    ensure!(
        checked["valid"] == true,
        "Original configuration is invalid"
    );
    let cached = preview::load_cached_sources(
        &request.path,
        &request.cache_dir,
        request.installed_dir.as_deref(),
        Some(&request.expected_binding),
    )
    .await?;
    let folder = cached
        .root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    ensure!(
        target.is_absolute()
            && target
                .parent()
                .and_then(|parent| parent.canonicalize().ok())
                .as_deref()
                == Some(folder)
            && target
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("conf")),
        "Managed graph requires a new configuration in the original folder"
    );
    let target = folder.join(
        target
            .file_name()
            .ok_or_else(|| anyhow!("Managed graph name is unavailable"))?,
    );
    ensure!(
        target != cached.root,
        "Managed graph cannot replace the original"
    );
    let (_, sources) = include_source_documents(&cached)?;
    let original = &sources
        .iter()
        .find(|document| document.path == cached.root)
        .ok_or_else(|| anyhow!("Original configuration source is missing"))?
        .original;
    let physical = profile::parse_str(
        original,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Original configuration is invalid"))?;
    let managed = profile::ManagedConfig::from_profile(&physical)
        .ok()
        .flatten()
        .ok_or_else(|| anyhow!("Original configuration is not managed"))?;
    // Validate selections before constructing either graph.
    profile::linked_managed_profile_graph_copy(
        original,
        &request.sections,
        &request.editable_sections,
    )
    .map_err(anyhow::Error::msg)?;
    let sections: Vec<_> = physical
        .sections
        .iter()
        .filter(|block| {
            block
                .entries
                .iter()
                .any(|entry| matches!(entry, profile::Entry::Include { .. }))
        })
        .map(|block| LinkedProfileSection {
            name: block.name.clone(),
            arg: block.arg.clone(),
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let seed = prepare_cached_profile_sections_graph_kind(
        &request.path,
        &request.cache_dir,
        request.installed_dir.as_deref(),
        &sections,
        Some(&request.expected_binding),
        true,
    )
    .await?;
    let independent_sections: Vec<_> = sections
        .into_iter()
        .filter(|section| !request.sections.contains(section))
        .collect();
    let independent = if independent_sections.is_empty() {
        None
    } else {
        Some(
            prepare_cached_profile_sections_graph_kind(
                &request.path,
                &request.cache_dir,
                request.installed_dir.as_deref(),
                &independent_sections,
                Some(&request.expected_binding),
                true,
            )
            .await?,
        )
    };
    let source = profile::linked_managed_profile_graph_copy(
        independent
            .as_ref()
            .map_or(original.as_str(), |plan| plan.graph.root.source.as_str()),
        &request.sections,
        &request.editable_sections,
    )
    .map_err(anyhow::Error::msg)?;
    let upstream_seed =
        profile::local_profile_copy(&seed.graph.root.source).map_err(anyhow::Error::msg)?;
    let upstream = profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
    let seed_documents = seed
        .graph
        .new_documents
        .iter()
        .map(|document| {
            let name = document
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| anyhow!("Managed seed filename is unavailable"))?;
            Ok(profile::PlannedLinkedSectionDocument {
                origin: document.origin.clone(),
                path: profile::resolve_remote_include_url(Some(&upstream), name)
                    .map_err(|_| anyhow!("Managed seed reference cannot be represented"))?
                    .into(),
                source: document.source.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let local_bytes = independent.as_ref().map_or(0, |plan| {
        plan.graph
            .new_documents
            .iter()
            .map(|document| document.source.len())
            .sum::<usize>()
    });
    let seed_bytes = seed_documents
        .iter()
        .map(|document| document.source.len())
        .sum::<usize>();
    ensure!(
        source
            .len()
            .saturating_add(upstream_seed.len())
            .saturating_add(local_bytes)
            .saturating_add(seed_bytes)
            <= 32 * 1024 * 1024,
        "Managed graph exceeds the aggregate size limit"
    );
    let mut prepared = CachedManagedProfileGraphPreparation {
        target,
        seed,
        independent,
        source,
        upstream_seed,
        seed_documents,
        candidate_digest: String::new(),
        candidate_conditions: String::new(),
        has_synchronized_sections: !request.sections.is_empty(),
    };
    let candidate = check_candidate(&cached, &prepared).await?;
    prepared.candidate_digest = profile_digest(&candidate)?;
    prepared.candidate_conditions = include_conditions_digest(&candidate)?;
    verify_cached_managed_profile_graph(&prepared).await?;
    Ok(prepared)
}

/// Private seed stage. Drop discards it unless a guarded commit succeeds.
pub struct PreparedManagedProfileGraphSeed<'a> {
    plan: &'a CachedManagedProfileGraphPreparation,
    generation: CacheGeneration,
    upstream: String,
}

/// Seed a missing managed upstream and its conditional include documents in
/// one private generation. Existing upstream cache and independent copies
/// need no seed and return None. This is not a cache or runtime handoff.
pub async fn prepare_cached_managed_profile_graph_seed(
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<Option<PreparedManagedProfileGraphSeed<'_>>> {
    prepare_graph_seed_for_phase(
        plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
    )
    .await
}

/// Finalize cache state after the native transaction has created every file.
/// The writer lease stays inside this call; the caller retains file ownership
/// and must use the returned receipt for handoff or cleanup verification.
pub async fn commit_cached_managed_profile_graph(
    plan: &CachedManagedProfileGraphPreparation,
    receipts: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<ManagedLinkedCacheReceipt> {
    let stage = prepare_graph_seed_for_phase(
        plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Published(receipts),
    )
    .await?;
    match stage {
        Some(stage) => stage.commit(receipts).await,
        None => verify_cached_managed_profile_graph_existing_cache(plan, receipts).await,
    }
}

/// Persist the expected cache handoff before the commit point. The record must
/// be resolved against the live generation, not treated as proof of success.
#[cfg(any(unix, windows))]
#[doc(hidden)]
pub async fn commit_cached_managed_profile_graph_with_checkpoint(
    plan: &CachedManagedProfileGraphPreparation,
    receipts: &[crate::profile_source_edit::PublishedProfileSource],
    checkpoint: &Path,
) -> Result<ManagedLinkedCacheReceipt> {
    let stage = prepare_graph_seed_for_phase(
        plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Published(receipts),
    )
    .await?;
    match stage {
        Some(stage) => stage.commit_with_checkpoint(receipts, checkpoint).await,
        None => {
            let receipt =
                verify_cached_managed_profile_graph_existing_cache(plan, receipts).await?;
            write_cache_commit_intent(
                checkpoint,
                plan,
                receipts,
                plan.original_cache_generation(),
                &receipt,
            )?;
            Ok(receipt)
        }
    }
}

async fn prepare_graph_seed_for_phase<'a>(
    plan: &'a CachedManagedProfileGraphPreparation,
    phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<Option<PreparedManagedProfileGraphSeed<'a>>> {
    verify_cached_managed_profile_graph_phase(plan, phase).await?;
    if !plan.has_synchronized_sections {
        return Ok(None);
    }
    let physical = profile::parse_str(
        &plan.seed.graph.root.original,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Original configuration is invalid"))?;
    let managed = profile::ManagedConfig::from_profile(&physical)
        .map_err(|_| anyhow!("Original managed configuration is invalid"))?
        .ok_or_else(|| anyhow!("Original configuration is not managed"))?;
    let upstream = profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
    let target = remote_cache::cache_file(&plan.seed.cache_generation, "include", &upstream);
    match std::fs::symlink_metadata(&target) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "Managed upstream cache is not a regular file"
            );
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let generation = CacheGeneration::begin(&plan.seed.cache_dir).await?;
    ensure!(
        generation.source_directory() == plan.seed.cache_generation,
        "Managed cache generation changed"
    );
    let modified = std::fs::metadata(&plan.seed.root_fingerprint.path)?.modified()?;
    for document in &plan.seed_documents {
        super::managed_cache::write_include_seed(
            generation.directory(),
            &document.path.to_string_lossy(),
            &document.source,
            modified,
        )?;
    }
    super::managed_cache::write_include_seed(
        generation.directory(),
        &upstream,
        &plan.upstream_seed,
        modified,
    )?;
    let prepared = PreparedManagedProfileGraphSeed {
        plan,
        generation,
        upstream,
    };
    prepared.verify()?;
    Ok(Some(prepared))
}

impl PreparedManagedProfileGraphSeed<'_> {
    /// Publish cache state only after jointly checking all created files and
    /// the actual staged namespace. The caller still owns file cleanup and
    /// runtime activation; this receipt is not an activation receipt.
    pub async fn commit(
        self,
        receipts: &[crate::profile_source_edit::PublishedProfileSource],
    ) -> Result<ManagedLinkedCacheReceipt> {
        self.commit_inner(receipts, |_, _| Ok(())).await
    }

    #[cfg(any(unix, windows))]
    async fn commit_with_checkpoint(
        self,
        receipts: &[crate::profile_source_edit::PublishedProfileSource],
        checkpoint: &Path,
    ) -> Result<ManagedLinkedCacheReceipt> {
        let plan = self.plan;
        self.commit_inner(receipts, |receipt, generation| {
            write_cache_commit_intent(checkpoint, plan, receipts, generation, receipt)
        })
        .await
    }

    async fn commit_inner(
        self,
        receipts: &[crate::profile_source_edit::PublishedProfileSource],
        before_publish: impl FnOnce(&ManagedLinkedCacheReceipt, &Path) -> Result<()>,
    ) -> Result<ManagedLinkedCacheReceipt> {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        self.verify()?;
        verify_created(self.plan, &ProfileSourceEditPhase::Published(receipts))?;
        let origin = &self.plan.seed;
        let directory = self.generation.directory();
        let original = preview::validate_cached_document(
            &origin.requested_path,
            directory,
            origin.installed_dir.as_deref(),
            None,
        )
        .await?;
        ensure!(original["valid"] == true, "Managed original is invalid");
        let loaded_original = preview::load_cached_sources(
            &origin.requested_path,
            directory,
            origin.installed_dir.as_deref(),
            original["binding"].as_str(),
        )
        .await?;
        ensure!(
            profile_digest(&loaded_original.loaded.profile)? == origin.preview.original_digest
                && include_conditions_digest(&loaded_original.loaded.profile)?
                    == origin.preview.original_conditions,
            "Managed original namespace changed"
        );
        let candidate = preview::validate_cached_document(
            self.plan.target(),
            directory,
            origin.installed_dir.as_deref(),
            None,
        )
        .await?;
        ensure!(candidate["valid"] == true, "Managed candidate is invalid");
        let loaded = preview::load_cached_sources(
            self.plan.target(),
            directory,
            origin.installed_dir.as_deref(),
            candidate["binding"].as_str(),
        )
        .await?;
        ensure!(
            profile_digest(&loaded.loaded.profile)? == self.plan.candidate_digest
                && include_conditions_digest(&loaded.loaded.profile)?
                    == self.plan.candidate_conditions,
            "Managed candidate namespace changed"
        );
        let mut options =
            preview::resource_expand_options(&loaded, origin.installed_dir.as_deref(), &[]).await?;
        options.retain_local_texts = true;
        let mut resources = BTreeSet::new();
        ensure!(
            rule_digest(
                &loaded.loaded.profile,
                self.plan.target(),
                &mut options,
                &mut resources
            )? == origin.preview.expanded_rule_digest,
            "Managed candidate rule resources changed"
        );
        let mut inputs = preview::input_fingerprints(
            &loaded.loaded.profile,
            &loaded.root,
            &loaded.lease.root,
            origin.installed_dir.as_deref(),
        )?;
        inputs.extend(preview::input_fingerprints(
            &loaded_original.loaded.profile,
            &loaded_original.root,
            &loaded_original.lease.root,
            origin.installed_dir.as_deref(),
        )?);
        let paths = inputs
            .into_keys()
            .map(|path| dependency_path(&path, directory))
            .collect();
        let staged_inputs = dependency_fingerprints(&paths)?;
        let original_binding = original["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Original binding is missing"))?
            .to_owned();
        let candidate_binding = candidate["binding"]
            .as_str()
            .ok_or_else(|| anyhow!("Candidate binding is missing"))?
            .to_owned();
        self.generation.prepare_commit()?;
        let receipt = ManagedLinkedCacheReceipt::new(original_binding, candidate_binding, true);
        self.verify()?;
        verify_created(self.plan, &ProfileSourceEditPhase::Published(receipts))?;
        ensure!(
            dependency_fingerprints(&paths)? == staged_inputs,
            "Managed staged inputs changed"
        );
        before_publish(&receipt, directory)?;
        self.verify()?;
        verify_created(self.plan, &ProfileSourceEditPhase::Published(receipts))?;
        ensure!(
            dependency_fingerprints(&paths)? == staged_inputs,
            "Managed staged inputs changed"
        );
        self.generation.commit()?;
        Ok(receipt)
    }

    /// Recheck source ownership and the complete private seed, without loading
    /// the old cache through its reader lock while holding the writer lock.
    pub fn verify(&self) -> Result<()> {
        self.generation.verify_source()?;
        let origin = &self.plan.seed;
        verify_original_sources(self.plan)?;
        let dependencies = &origin.preview.dependencies;
        for (path, expected) in dependencies {
            if let Ok(relative) = path.strip_prefix(&origin.cache_generation) {
                let copied = self.generation.directory().join(relative);
                if expected.is_some() {
                    ensure!(
                        spike_profile_files::read::read_file(path)?
                            == spike_profile_files::read::read_file(&copied)?,
                        "Copied managed graph cache changed"
                    );
                } else {
                    ensure!(
                        !copied.try_exists()?,
                        "Missing managed graph cache input appeared"
                    );
                }
            }
        }
        let old_target =
            remote_cache::cache_file(&origin.cache_generation, "include", &self.upstream);
        ensure!(
            std::fs::symlink_metadata(old_target)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Managed upstream cache appeared during preparation"
        );
        for (url, source) in
            std::iter::once((self.upstream.as_str(), self.plan.upstream_seed.as_str())).chain(
                self.plan.seed_documents.iter().map(|document| {
                    (
                        document.path.to_str().unwrap_or_default(),
                        document.source.as_str(),
                    )
                }),
            )
        {
            let target = remote_cache::cache_file(self.generation.directory(), "include", url);
            ensure!(
                std::fs::symlink_metadata(&target)?.is_file()
                    && spike_profile_files::read::read_file(&target)? == source.as_bytes(),
                "Managed graph seed changed"
            );
        }
        Ok(())
    }
}

/// Bind already-created files when no cache seed is needed. Synchronized
/// sections use the actual existing upstream, not the preparation's seed.
/// This neither publishes cache state nor activates a runtime.
pub async fn verify_cached_managed_profile_graph_existing_cache(
    plan: &CachedManagedProfileGraphPreparation,
    receipts: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<ManagedLinkedCacheReceipt> {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Published(receipts))
        .await?;
    let origin = &plan.seed;
    let reader = CacheRead::open(&origin.cache_dir).await?;
    ensure!(
        reader.root == origin.cache_generation,
        "Managed cache generation changed"
    );
    if plan.has_synchronized_sections {
        let physical = profile::parse_str(
            &origin.graph.root.original,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|_| anyhow!("Original configuration is invalid"))?;
        let managed = profile::ManagedConfig::from_profile(&physical)
            .map_err(|_| anyhow!("Original managed configuration is invalid"))?
            .ok_or_else(|| anyhow!("Original configuration is not managed"))?;
        let upstream = profile::resolve_remote_include_url(None, &managed.url)
            .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
        ensure!(
            std::fs::symlink_metadata(remote_cache::cache_file(
                &reader.root,
                "include",
                &upstream
            ))?
            .is_file(),
            "Managed upstream cache is not a regular file"
        );
    }
    let original = preview::validate_cached_document(
        &origin.requested_path,
        &origin.cache_dir,
        origin.installed_dir.as_deref(),
        Some(&origin.binding),
    )
    .await?;
    ensure!(original["valid"] == true, "Managed original is invalid");
    let candidate = preview::validate_cached_document(
        plan.target(),
        &origin.cache_dir,
        origin.installed_dir.as_deref(),
        None,
    )
    .await?;
    ensure!(candidate["valid"] == true, "Managed candidate is invalid");
    let candidate_binding = candidate["binding"]
        .as_str()
        .ok_or_else(|| anyhow!("Candidate binding is missing"))?
        .to_owned();
    if !plan.has_synchronized_sections {
        let loaded = preview::load_cached_sources(
            plan.target(),
            &origin.cache_dir,
            origin.installed_dir.as_deref(),
            Some(&candidate_binding),
        )
        .await?;
        ensure!(
            profile_digest(&loaded.loaded.profile)? == plan.candidate_digest
                && include_conditions_digest(&loaded.loaded.profile)? == plan.candidate_conditions,
            "Managed independent candidate namespace changed"
        );
    }
    verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Published(receipts))
        .await?;
    preview::validate_cached_document(
        plan.target(),
        &origin.cache_dir,
        origin.installed_dir.as_deref(),
        Some(&candidate_binding),
    )
    .await?;
    ensure!(
        CacheRead::open(&origin.cache_dir).await?.root == reader.root,
        "Managed cache generation changed"
    );
    Ok(ManagedLinkedCacheReceipt::new(
        origin.binding.clone(),
        candidate_binding,
        false,
    ))
}

/// Check the live cache bindings after handoff or caller-owned file cleanup.
/// Restoration leaves committed seed caches intact; it does not roll back the
/// cache pointer, delete files, or certify a runtime revision.
pub async fn verify_cached_managed_profile_graph_cache_handoff(
    plan: &CachedManagedProfileGraphPreparation,
    receipt: &ManagedLinkedCacheReceipt,
    phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<()> {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    ensure!(
        !matches!(phase, ProfileSourceEditPhase::Original),
        "Managed cache handoff requires a published or restored phase"
    );
    verify_created(plan, &phase)?;
    let generation = verify_handoff_original(plan, receipt).await?;
    let origin = &plan.seed;
    if matches!(phase, ProfileSourceEditPhase::Published(_)) {
        let candidate = preview::validate_cached_document(
            plan.target(),
            &origin.cache_dir,
            origin.installed_dir.as_deref(),
            Some(receipt.candidate_binding()),
        )
        .await?;
        ensure!(candidate["valid"] == true, "Managed candidate is invalid");
    }
    verify_original_sources(plan)?;
    verify_created(plan, &phase)?;
    ensure!(
        CacheRead::open(&origin.cache_dir).await?.root == generation,
        "Managed cache changed during handoff verification"
    );
    Ok(())
}

async fn verify_handoff_original(
    plan: &CachedManagedProfileGraphPreparation,
    receipt: &ManagedLinkedCacheReceipt,
) -> Result<PathBuf> {
    verify_original_sources(plan)?;
    let origin = &plan.seed;
    let original = preview::validate_cached_document(
        &origin.requested_path,
        &origin.cache_dir,
        origin.installed_dir.as_deref(),
        Some(receipt.original_binding()),
    )
    .await?;
    ensure!(original["valid"] == true, "Managed original is invalid");
    let loaded = preview::load_cached_sources(
        &origin.requested_path,
        &origin.cache_dir,
        origin.installed_dir.as_deref(),
        Some(receipt.original_binding()),
    )
    .await?;
    ensure!(
        profile_digest(&loaded.loaded.profile)? == origin.preview.original_digest
            && include_conditions_digest(&loaded.loaded.profile)?
                == origin.preview.original_conditions,
        "Managed original namespace changed after cache handoff"
    );
    verify_original_sources(plan)?;
    ensure!(
        CacheRead::open(&origin.cache_dir).await?.root == loaded.lease.root,
        "Managed cache changed during handoff verification"
    );
    Ok(loaded.lease.root.clone())
}

/// Revalidate a rollback's recorded identities. Removed files stay absent;
/// remaining files must still match, and unrecorded destinations are not adopted.
#[cfg(any(unix, windows))]
#[doc(hidden)]
pub async fn verify_cached_managed_profile_graph_rollback(
    plan: &CachedManagedProfileGraphPreparation,
    recorded: &[crate::profile_source_edit::PublishedProfileSource],
    receipt: Option<&ManagedLinkedCacheReceipt>,
) -> Result<()> {
    verify_rollback_files(plan, recorded)?;
    if let Some(receipt) = receipt {
        verify_handoff_original(plan, receipt).await?;
    } else {
        verify_bound_graph_candidate(plan).await?;
    }
    verify_rollback_files(plan, recorded)
}

#[cfg(any(unix, windows))]
pub(super) fn verify_rollback_files(
    plan: &CachedManagedProfileGraphPreparation,
    recorded: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<()> {
    let paths: BTreeSet<_> = recorded.iter().map(|file| file.path.as_path()).collect();
    ensure!(
        paths.len() == recorded.len(),
        "Rollback identities are duplicated"
    );
    let planned: BTreeSet<_> = std::iter::once(plan.target())
        .chain(
            plan.creations()
                .iter()
                .map(|document| document.path.as_path()),
        )
        .collect();
    ensure!(
        paths.is_subset(&planned),
        "Rollback contains an unknown destination"
    );
    let mut remaining = Vec::new();
    for file in recorded {
        match std::fs::symlink_metadata(&file.path) {
            Ok(_) => remaining.push(crate::profile_source_edit::PublishedProfileSource {
                path: file.path.clone(),
                identity: file.identity,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    verify_creation_subset(plan, &remaining)
}

/// Physical cleanup only: absence does not certify the original namespace or cache binding.
#[cfg(any(unix, windows))]
#[doc(hidden)]
pub fn verify_cached_managed_profile_graph_rollback_complete(
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<()> {
    verify_created(
        plan,
        &crate::profile_source_edit::ProfileSourceEditPhase::Restored(&[]),
    )
}

fn verify_original_sources(plan: &CachedManagedProfileGraphPreparation) -> Result<()> {
    let origin = &plan.seed;
    ensure!(
        origin.requested_path.canonicalize()? == origin.root_fingerprint.path
            && crate::file::management::fingerprint(&origin.root_fingerprint.path, None)?
                == origin.root_fingerprint,
        "Managed graph original changed"
    );
    let dependencies = &origin.preview.dependencies;
    ensure!(
        dependency_fingerprints(&dependencies.keys().cloned().collect())? == *dependencies,
        "Managed graph dependencies changed"
    );
    Ok(())
}

async fn check_candidate(
    cached: &preview::CachedSources,
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<Profile> {
    let mut local = HashMap::new();
    let mut remote = HashMap::new();
    for document in &plan.seed.sources {
        if remote_cache::looks_like_url(&document.path.to_string_lossy()) {
            remote.insert(
                document.path.to_string_lossy().into_owned(),
                profile::RemoteIncludeDocument {
                    source: document.path.clone(),
                    text: document.original.clone(),
                },
            );
        } else {
            local.insert(document.path.canonicalize()?, document.original.clone());
        }
    }
    ensure!(
        local
            .insert(plan.target.clone(), plan.source.clone())
            .is_none(),
        "Managed graph target conflicts with an original source"
    );
    for document in plan.creations() {
        ensure!(
            local
                .insert(document.path.clone(), document.source.clone())
                .is_none(),
            "Managed graph paths conflict"
        );
    }
    let physical = profile::parse_str(
        &plan.seed.graph.root.original,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Original configuration is invalid"))?;
    let managed = profile::ManagedConfig::from_profile(&physical)
        .ok()
        .flatten()
        .ok_or_else(|| anyhow!("Original configuration is not managed"))?;
    let upstream = profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
    remote.insert(
        upstream.clone(),
        profile::RemoteIncludeDocument {
            source: upstream.into(),
            text: plan.upstream_seed.clone(),
        },
    );
    for document in &plan.seed_documents {
        ensure!(
            remote
                .insert(
                    document.path.to_string_lossy().into_owned(),
                    profile::RemoteIncludeDocument {
                        source: document.path.clone(),
                        text: document.source.clone(),
                    }
                )
                .is_none(),
            "Managed seed paths conflict"
        );
    }
    let parsed =
        profile::parse_planned_profile(&plan.target, &ParseOptions::default(), local, remote)
            .map_err(|_| anyhow!("Managed graph candidate is invalid"))?;
    ensure!(
        include_conditions_digest(&parsed)? == plan.seed.preview.original_conditions,
        "Managed graph include conditions changed"
    );
    let candidate = remote_include::apply_loaded_modules(
        parsed,
        &plan.target,
        &ParseOptions::default(),
        plan.seed.installed_dir.as_deref(),
        None,
    )
    .map_err(|_| anyhow!("Managed graph module namespace is unavailable"))?;
    check_document_errors(&cached.loaded.profile, &candidate)?;
    let mut options =
        preview::resource_expand_options(cached, plan.seed.installed_dir.as_deref(), &[]).await?;
    options.local_texts_only = true;
    let mut resources = BTreeSet::new();
    ensure!(
        rule_digest(&candidate, &plan.target, &mut options, &mut resources)?
            == plan.seed.preview.expanded_rule_digest,
        "Managed graph would change expanded rule resources"
    );
    Ok(candidate)
}

/// Revalidate bound inputs and both candidate graphs; this is not publication.
pub async fn verify_cached_managed_profile_graph(
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<()> {
    verify_cached_managed_profile_graph_phase(
        plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
    )
    .await
}

/// Verify native files and the private seeded candidate. This does not publish
/// cache state or certify the candidate's actual cache/runtime binding.
pub async fn verify_cached_managed_profile_graph_phase(
    plan: &CachedManagedProfileGraphPreparation,
    phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<()> {
    verify_created(plan, &phase)?;
    verify_bound_graph_candidate(plan).await?;
    verify_created(plan, &phase)?;
    Ok(())
}

/// Check the exact recorded subset during creation. Unrecorded destinations
/// must still be absent; this is not cache handoff or deletion authority.
#[doc(hidden)]
pub async fn verify_cached_managed_profile_graph_creation(
    plan: &CachedManagedProfileGraphPreparation,
    created: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<()> {
    verify_creation_subset(plan, created)?;
    verify_bound_graph_candidate(plan).await?;
    verify_creation_subset(plan, created)?;
    Ok(())
}

async fn verify_bound_graph_candidate(plan: &CachedManagedProfileGraphPreparation) -> Result<()> {
    verify_cached_profile_section_graph(&plan.seed).await?;
    if let Some(independent) = &plan.independent {
        let cached = load_section_graph_sources(independent).await?;
        ensure!(
            check_section_graph_candidate(
                &cached,
                &independent.sources,
                &independent.graph,
                independent.installed_dir.as_deref()
            )
            .await?
                == independent.preview,
            "Managed independent graph changed"
        );
    }
    let cached = load_section_graph_sources(&plan.seed).await?;
    let candidate = check_candidate(&cached, plan).await?;
    ensure!(
        profile_digest(&candidate)? == plan.candidate_digest
            && include_conditions_digest(&candidate)? == plan.candidate_conditions,
        "Managed graph candidate changed"
    );
    load_section_graph_sources(&plan.seed).await?;
    Ok(())
}

fn verify_creation_subset(
    plan: &CachedManagedProfileGraphPreparation,
    created: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<()> {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    let paths: BTreeSet<_> = created.iter().map(|file| file.path.as_path()).collect();
    ensure!(
        paths.len() == created.len(),
        "Created graph identities are duplicated"
    );
    let files = std::iter::once((plan.target.as_path(), plan.source.as_str())).chain(
        plan.creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str())),
    );
    let (present, absent): (Vec<_>, Vec<_>) = files.partition(|(path, _)| paths.contains(path));
    ensure!(
        present.len() == created.len(),
        "Created graph identities contain an unknown destination"
    );
    let folder = plan
        .seed
        .graph
        .root
        .path
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    super::graph_copy::verify_created_files(
        folder,
        &present,
        &ProfileSourceEditPhase::Published(created),
    )?;
    super::graph_copy::verify_created_files(folder, &absent, &ProfileSourceEditPhase::Original)
}

fn verify_created(
    plan: &CachedManagedProfileGraphPreparation,
    phase: &crate::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<()> {
    let folder = plan
        .seed
        .graph
        .root
        .path
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let files: Vec<_> = std::iter::once((plan.target.as_path(), plan.source.as_str()))
        .chain(
            plan.creations()
                .iter()
                .map(|document| (document.path.as_path(), document.source.as_str())),
        )
        .collect();
    super::graph_copy::verify_created_files(folder, &files, phase)
}

/// Written by the cache commit and read back as `CacheCommitRecord` by
/// `load_managed_graph_cache_commit_checkpoint`.
#[derive(Serialize)]
struct CacheCommitRecordRef<'a> {
    version: u32,
    plan: &'a CachedManagedProfileGraphPreparation,
    files: &'a [crate::profile_source_edit::PublishedProfileSource],
    expected_cache_generation: &'a Path,
    expected_receipt: &'a ManagedLinkedCacheReceipt,
}

// Called only after the cache writer has verified its private successor and
// complete file publication, while it still holds the writer lease.
fn write_cache_commit_intent(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    files: &[crate::profile_source_edit::PublishedProfileSource],
    expected_cache_generation: &Path,
    expected_receipt: &ManagedLinkedCacheReceipt,
) -> Result<()> {
    write_record(
        path,
        &CacheCommitRecordRef {
            version: CHECKPOINT_VERSION,
            plan,
            files,
            expected_cache_generation,
            expected_receipt,
        },
    )
}

#[cfg(test)]
mod seed_tests {
    use super::*;
    #[cfg(unix)]
    use crate::unlink::transaction::{
        load_prepared_managed_graph_checkpoint, load_published_managed_graph_checkpoint,
        save_prepared_managed_graph_checkpoint,
    };

    #[cfg(unix)]
    #[tokio::test]
    async fn single_file_managed_graph_preserves_root_and_roundtrips_checkpoint() {
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            let original = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n";
            std::fs::write(&fixture.original, original).unwrap();
            let plan = fixture.plan(synchronized).await;
            assert!(plan.creations().is_empty());
            assert!(plan.seed_documents().is_empty());
            assert_eq!(plan.seed.graph.root.original, original);
            assert_eq!(plan.seed.graph.root.source, original);
            let checkpoint = checkpoint_directory(&fixture).join("prepared.json");
            save_prepared_managed_graph_checkpoint(&checkpoint, &plan)
                .await
                .unwrap();
            let restored = load_prepared_managed_graph_checkpoint(&checkpoint)
                .await
                .unwrap();
            let files = fixture.create(&restored);
            let receipt = commit_cached_managed_profile_graph(&restored, &files)
                .await
                .unwrap();
            assert_eq!(files.len(), 1);
            assert_eq!(
                std::fs::read_to_string(&fixture.original).unwrap(),
                original
            );
            for file in files {
                std::fs::remove_file(file.path).unwrap();
            }
            verify_cached_managed_profile_graph_cache_handoff(
                &restored,
                &receipt,
                crate::profile_source_edit::ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .unwrap();
            assert!(
                prepare_cached_profile_sections_graph_kind(
                    &fixture.original,
                    &fixture.cache,
                    None,
                    &[],
                    None,
                    false
                )
                .await
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rollback_checkpoint_reloads_after_each_removal_before_and_after_cache_commit() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        use crate::unlink::transaction::{
            load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
        };
        for synchronized in [false, true] {
            for committed in [false, true] {
                let fixture = Fixture::new();
                fixture.add_independent_general();
                let path = checkpoint_directory(&fixture).join("restoring.json");
                let plan = fixture.plan(synchronized).await;
                let files = fixture.create(&plan);
                let receipt = if committed {
                    Some(
                        commit_cached_managed_profile_graph(&plan, &files)
                            .await
                            .unwrap(),
                    )
                } else {
                    None
                };
                save_managed_graph_rollback_checkpoint(&path, &plan, &files, receipt.as_ref())
                    .await
                    .unwrap();
                let cache = CacheRead::open(&fixture.cache).await.unwrap().root.clone();
                drop(receipt);
                drop(plan);
                for count in 0..=files.len() {
                    let (restored, recorded, receipt) =
                        load_managed_graph_rollback_checkpoint(&path)
                            .await
                            .unwrap()
                            .into_parts();
                    assert_eq!(recorded.len(), files.len());
                    assert_eq!(receipt.is_some(), committed);
                    if count == files.len() {
                        if let Some(receipt) = &receipt {
                            verify_cached_managed_profile_graph_cache_handoff(
                                &restored,
                                receipt,
                                ProfileSourceEditPhase::Restored(&[]),
                            )
                            .await
                            .unwrap();
                        } else {
                            verify_cached_managed_profile_graph_phase(
                                &restored,
                                ProfileSourceEditPhase::Restored(&[]),
                            )
                            .await
                            .unwrap();
                        }
                    } else {
                        std::fs::remove_file(&files[count].path).unwrap();
                    }
                    assert_eq!(CacheRead::open(&fixture.cache).await.unwrap().root, cache);
                }
                std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
                assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rollback_checkpoint_rejects_replacements_and_unknown_missing_destinations() {
        use crate::profile_source_edit::PublishedProfileSource;
        use crate::unlink::transaction::{
            load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
        };
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let path = checkpoint_directory(&fixture).join("restoring.json");
        let plan = fixture.plan(false).await;
        let files = fixture.create(&plan);
        let unknown = [PublishedProfileSource {
            path: fixture.root.join("unknown.conf"),
            identity: [0, 0],
        }];
        assert!(
            save_managed_graph_rollback_checkpoint(&path, &plan, &unknown, None)
                .await
                .is_err()
        );
        assert!(!path.exists());
        let duplicated = [
            PublishedProfileSource {
                path: files[0].path.clone(),
                identity: files[0].identity,
            },
            PublishedProfileSource {
                path: files[0].path.clone(),
                identity: files[0].identity,
            },
        ];
        assert!(
            save_managed_graph_rollback_checkpoint(&path, &plan, &duplicated, None)
                .await
                .is_err()
        );
        assert!(!path.exists());
        save_managed_graph_rollback_checkpoint(&path, &plan, &files, None)
            .await
            .unwrap();
        assert!(
            load_published_managed_graph_checkpoint(&path)
                .await
                .is_err()
        );
        let replacement = fixture.root.join("replacement.tmp");
        std::fs::write(&replacement, std::fs::read(&files[0].path).unwrap()).unwrap();
        std::fs::rename(&replacement, &files[0].path).unwrap();
        assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
        assert!(files.iter().all(|file| file.path.exists()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rollback_checkpoint_does_not_adopt_unrecorded_files() {
        use crate::unlink::transaction::{
            load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
        };
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let path = checkpoint_directory(&fixture).join("restoring.json");
        let plan = fixture.plan(false).await;
        let files = fixture.create_count(&plan, 1);
        save_managed_graph_rollback_checkpoint(&path, &plan, &files, None)
            .await
            .unwrap();
        assert!(!plan.target().exists());
        std::fs::write(plan.target(), plan.source()).unwrap();
        assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
        assert_eq!(
            std::fs::read_to_string(plan.target()).unwrap(),
            plan.source()
        );
        assert!(files[0].path.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn checkpoint_cleanup_preserves_changed_inputs_without_granting_cache_receipts() {
        use crate::unlink::transaction::*;
        for kind in [
            "prepared",
            "creating",
            "publishing",
            "published",
            "cache_commit",
        ] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let plan = fixture.plan(true).await;
            let directory = checkpoint_directory(&fixture);
            let checkpoint = directory.join("snapshot.json");
            let restoring = directory.join("restoring.json");
            let files = if kind == "prepared" {
                Vec::new()
            } else {
                fixture.create(&plan)
            };
            match kind {
                "prepared" => save_prepared_managed_graph_checkpoint(&checkpoint, &plan)
                    .await
                    .unwrap(),
                "creating" => save_managed_graph_creation_checkpoint(&checkpoint, &plan, &files)
                    .await
                    .unwrap(),
                "publishing" => {
                    save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                        .await
                        .unwrap()
                }
                "published" => {
                    save_published_managed_graph_checkpoint(&checkpoint, &plan, &files, None)
                        .await
                        .unwrap()
                }
                "cache_commit" => {
                    commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &checkpoint)
                        .await
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let cache_pointer = fixture.cache.join("remote-cache.json");
            if cache_pointer.exists() {
                std::fs::write(&cache_pointer, b"mock-changed-cache").unwrap();
            }
            let cache_before = std::fs::read(&cache_pointer).ok();
            std::fs::write(&fixture.original, "# changed original\n").unwrap();
            let original_before = std::fs::read(&fixture.original).unwrap();
            let begin = || {
                begin_managed_graph_checkpoint_rollback(
                    &checkpoint,
                    serde_json::from_value(serde_json::json!(kind)).unwrap(),
                    &restoring,
                )
            };
            if let Some(file) = files.first() {
                let parked = directory.join("parked");
                std::fs::rename(&file.path, &parked).unwrap();
                std::fs::write(&file.path, b"# foreign\n").unwrap();
                assert!(begin().is_err());
                assert!(!restoring.exists());
                std::fs::remove_file(&file.path).unwrap();
                std::fs::rename(&parked, &file.path).unwrap();
            }
            begin().unwrap();
            assert!(begin().is_err());
            let (restored, recorded, receipt) =
                load_managed_graph_rollback_cleanup_checkpoint(&restoring)
                    .unwrap()
                    .into_parts();
            assert!(receipt.is_none());
            assert_eq!(recorded.len(), files.len());
            assert!(
                verify_cached_managed_profile_graph(&restored)
                    .await
                    .is_err()
            );
            for file in files {
                std::fs::remove_file(file.path).unwrap();
            }
            verify_cached_managed_profile_graph_rollback_complete(&restored).unwrap();
            assert_eq!(std::fs::read(&fixture.original).unwrap(), original_before);
            assert_eq!(std::fs::read(&cache_pointer).ok(), cache_before);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recorded_cleanup_does_not_certify_changed_original_bindings() {
        use crate::unlink::transaction::{
            load_managed_graph_rollback_checkpoint, load_managed_graph_rollback_cleanup_checkpoint,
            save_managed_graph_rollback_checkpoint,
        };
        for committed in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let plan = fixture.plan(true).await;
            let files = fixture.create(&plan);
            let receipt = if committed {
                Some(
                    commit_cached_managed_profile_graph(&plan, &files)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let changed = "[Rule]\nFINAL,REJECT\n";
            std::fs::write(&fixture.original, changed).unwrap();
            let path = checkpoint_directory(&fixture).join("restoring.json");
            save_managed_graph_rollback_checkpoint(&path, &plan, &files, receipt.as_ref())
                .await
                .unwrap();
            assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
            let (restored, _, _) = load_managed_graph_rollback_cleanup_checkpoint(&path)
                .unwrap()
                .into_parts();
            assert!(verify_cached_managed_profile_graph_rollback_complete(&restored).is_err());
            for file in files {
                std::fs::remove_file(file.path).unwrap();
            }
            verify_cached_managed_profile_graph_rollback_complete(&restored).unwrap();
            assert_eq!(std::fs::read_to_string(&fixture.original).unwrap(), changed);
            assert!(
                verify_cached_managed_profile_graph(&restored)
                    .await
                    .is_err()
            );
            std::fs::write(restored.target(), restored.source()).unwrap();
            assert!(load_managed_graph_rollback_cleanup_checkpoint(&path).is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn creation_checkpoint_revalidates_every_subset_without_accepting_unrecorded_files() {
        use crate::unlink::transaction::{
            load_managed_graph_creation_checkpoint, save_managed_graph_creation_checkpoint,
        };
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let directory = checkpoint_directory(&fixture);
            let plan = fixture.plan(synchronized).await;
            let documents: Vec<_> = plan
                .creations()
                .iter()
                .map(|document| (document.path.as_path(), document.source.as_str()))
                .chain(std::iter::once((plan.target(), plan.source())))
                .collect();
            for count in 0..=documents.len() {
                let created = fixture.create_count(&plan, count);
                let path = directory.join(format!("creating-{count}.json"));
                save_managed_graph_creation_checkpoint(&path, &plan, &created)
                    .await
                    .unwrap();
                let (restored, recorded) = load_managed_graph_creation_checkpoint(&path)
                    .await
                    .unwrap()
                    .into_parts();
                assert_eq!(recorded.len(), count);
                verify_cached_managed_profile_graph_creation(&restored, &recorded)
                    .await
                    .unwrap();
                if count < documents.len() {
                    assert!(
                        commit_cached_managed_profile_graph(&restored, &recorded)
                            .await
                            .is_err()
                    );
                    let (unrecorded, source) = documents[count];
                    std::fs::write(unrecorded, source).unwrap();
                    assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                    std::fs::remove_file(unrecorded).unwrap();
                }
                if let Some(first) = created.first() {
                    let bytes = std::fs::read(&first.path).unwrap();
                    std::fs::write(&first.path, "# changed mock creation\n").unwrap();
                    assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                    std::fs::write(&first.path, &bytes).unwrap();
                    let retained = first.path.with_extension("retained");
                    std::fs::rename(&first.path, &retained).unwrap();
                    std::fs::write(&first.path, &bytes).unwrap();
                    assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                    std::fs::remove_file(&first.path).unwrap();
                    std::fs::rename(&retained, &first.path).unwrap();
                    let duplicated = [
                        crate::profile_source_edit::PublishedProfileSource {
                            path: first.path.clone(),
                            identity: first.identity,
                        },
                        crate::profile_source_edit::PublishedProfileSource {
                            path: first.path.clone(),
                            identity: first.identity,
                        },
                    ];
                    assert!(
                        verify_cached_managed_profile_graph_creation(&restored, &duplicated)
                            .await
                            .is_err()
                    );
                }
                let unknown = [crate::profile_source_edit::PublishedProfileSource {
                    path: fixture.root.join("Unknown.conf"),
                    identity: [0, 0],
                }];
                assert!(
                    verify_cached_managed_profile_graph_creation(&restored, &unknown)
                        .await
                        .is_err()
                );
                verify_cached_managed_profile_graph_creation(&restored, &recorded)
                    .await
                    .unwrap();
                for file in created {
                    std::fs::remove_file(file.path).unwrap();
                }
            }
            assert!(!fixture.cache.join("remote-cache.json").exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publication_checkpoint_retains_staged_identities_before_and_after_linking() {
        use crate::profile_source_edit::PublishedProfileSource;
        use crate::unlink::transaction::{
            load_managed_graph_creation_checkpoint, load_managed_graph_publication_checkpoint,
            save_managed_graph_publication_checkpoint,
        };
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let directory = checkpoint_directory(&fixture);
            let plan = fixture.plan(synchronized).await;
            let documents: Vec<_> = plan
                .creations()
                .iter()
                .map(|document| (document.path.as_path(), document.source.as_str()))
                .chain(std::iter::once((plan.target(), plan.source())))
                .collect();
            let mut files = Vec::new();
            for (index, (target, source)) in documents.iter().enumerate() {
                let stage = directory.join(format!("staged-{index}"));
                std::fs::write(&stage, source).unwrap();
                files.push(PublishedProfileSource {
                    path: target.to_path_buf(),
                    identity: spike_fs::identity::path_identity(&stage).unwrap().unwrap(),
                });
                let checkpoint = directory.join(format!("publishing-{index}.json"));
                save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                    .await
                    .unwrap();
                assert!(
                    save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                        .await
                        .is_err()
                );
                assert!(
                    load_managed_graph_creation_checkpoint(&checkpoint)
                        .await
                        .is_err()
                );
                let (restored, recorded) = load_managed_graph_publication_checkpoint(&checkpoint)
                    .await
                    .unwrap()
                    .into_parts();
                assert_eq!(recorded.len(), index + 1);
                assert_eq!(recorded[index].identity, files[index].identity);
                assert!(!target.exists());
                assert!(
                    commit_cached_managed_profile_graph(&restored, &recorded)
                        .await
                        .is_err()
                );
                std::fs::write(target, source).unwrap();
                assert!(
                    load_managed_graph_publication_checkpoint(&checkpoint)
                        .await
                        .is_err()
                );
                std::fs::remove_file(target).unwrap();
                std::fs::hard_link(&stage, target).unwrap();
                std::fs::remove_file(&stage).unwrap();
                load_managed_graph_publication_checkpoint(&checkpoint)
                    .await
                    .unwrap();
                std::fs::write(target, "# changed mock publication\n").unwrap();
                assert!(
                    load_managed_graph_publication_checkpoint(&checkpoint)
                        .await
                        .is_err()
                );
                std::fs::write(target, source).unwrap();
                if let Some((unrecorded, body)) = documents.get(index + 1) {
                    std::fs::write(unrecorded, body).unwrap();
                    assert!(
                        load_managed_graph_publication_checkpoint(&checkpoint)
                            .await
                            .is_err()
                    );
                    std::fs::remove_file(unrecorded).unwrap();
                }
                let original = std::fs::read(&fixture.original).unwrap();
                std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
                assert!(
                    load_managed_graph_publication_checkpoint(&checkpoint)
                        .await
                        .is_err()
                );
                std::fs::write(&fixture.original, original).unwrap();
            }
            verify_cached_managed_profile_graph_creation(&plan, &files)
                .await
                .unwrap();
            assert!(!fixture.cache.join("remote-cache.json").exists());
        }
    }

    #[cfg(unix)]
    fn checkpoint_directory(fixture: &Fixture) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let directory = fixture.root.join("recovery");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_commit_checkpoint_survives_process_exit_at_commit_boundary() {
        use crate::unlink::transaction::{
            ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
        };
        for (boundary, code, outcome) in [
            ("before", 73, ManagedGraphCacheCommitOutcome::Pending),
            ("after", 74, ManagedGraphCacheCommitOutcome::Committed),
        ] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let path = checkpoint_directory(&fixture).join("cache-intent.json");
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    format!(
                        "{}::cache_commit_checkpoint_process_fixture",
                        module_path!().trim_start_matches("spike_editor::")
                    )
                    .as_str(),
                    "--ignored",
                ])
                .env("SPIKE_TEST_GRAPH_COMMIT_ROOT", &fixture.root)
                .env("SPIKE_TEST_GRAPH_COMMIT_BOUNDARY", boundary)
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(code),
                "child did not reach {boundary} commit boundary: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
                .await
                .unwrap();
            assert_eq!(checkpoint.outcome(), outcome);
            assert_eq!(
                checkpoint.committed_receipt().is_some(),
                boundary == "after"
            );
            assert!(checkpoint.plan().target().exists());
            assert!(checkpoint.files().iter().all(|file| file.path.exists()));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "subprocess fixture invoked by the commit-boundary test"]
    async fn cache_commit_checkpoint_process_fixture() {
        let root = PathBuf::from(std::env::var_os("SPIKE_TEST_GRAPH_COMMIT_ROOT").unwrap());
        let fixture = Fixture {
            original: root.join("Original.conf"),
            cache: root.join("cache"),
            root,
        };
        let path = fixture.root.join("recovery/cache-intent.json");
        let plan = fixture.plan(true).await;
        let files = fixture.create(&plan);
        match std::env::var("SPIKE_TEST_GRAPH_COMMIT_BOUNDARY")
            .unwrap()
            .as_str()
        {
            "before" => {
                let stage = prepare_graph_seed_for_phase(
                    &plan,
                    crate::profile_source_edit::ProfileSourceEditPhase::Published(&files),
                )
                .await
                .unwrap()
                .unwrap();
                stage
                    .commit_inner(&files, |receipt, generation| {
                        write_cache_commit_intent(&path, &plan, &files, generation, receipt)?;
                        // Exit skips destructors, leaving the durable intent and private generation.
                        std::process::exit(73);
                    })
                    .await
                    .unwrap();
            }
            "after" => {
                commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
                    .await
                    .unwrap();
                std::process::exit(74);
            }
            _ => panic!("unknown mock commit boundary"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recorded_cache_commit_resolves_live_outcome_in_both_branches() {
        use crate::unlink::transaction::{
            ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
        };
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let path = checkpoint_directory(&fixture).join("cache-intent.json");
            let plan = fixture.plan(synchronized).await;
            let files = fixture.create(&plan);
            let receipt = commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
                .await
                .unwrap();
            assert_eq!(receipt.cache_changed(), synchronized);
            drop(receipt);
            drop(files);
            drop(plan);
            let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
                .await
                .unwrap();
            assert_eq!(
                checkpoint.outcome(),
                ManagedGraphCacheCommitOutcome::Committed
            );
            assert!(checkpoint.committed_receipt().is_some());
            assert_eq!(
                checkpoint.files().len(),
                checkpoint.plan().creations().len() + 1
            );
            let other = CacheGeneration::begin(&fixture.cache).await.unwrap();
            other.prepare_commit().unwrap();
            other.commit().unwrap();
            drop(other);
            assert!(
                load_managed_graph_cache_commit_checkpoint(&path)
                    .await
                    .is_err()
            );
            assert!(checkpoint.plan().target().exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recorded_cache_commit_interruption_before_pointer_switch_remains_pending() {
        use crate::unlink::transaction::{
            ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
        };
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let path = checkpoint_directory(&fixture).join("cache-intent.json");
        let plan = fixture.plan(true).await;
        let files = fixture.create(&plan);
        let stage = prepare_graph_seed_for_phase(
            &plan,
            crate::profile_source_edit::ProfileSourceEditPhase::Published(&files),
        )
        .await
        .unwrap()
        .unwrap();
        let expected_generation = stage.generation.directory().to_path_buf();
        let result = stage
            .commit_inner(&files, |receipt, generation| {
                write_cache_commit_intent(&path, &plan, &files, generation, receipt)?;
                Err(anyhow!("mock interruption before cache publication"))
            })
            .await;
        assert!(result.is_err());
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert!(!expected_generation.exists());
        drop(files);
        drop(plan);
        let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
            .await
            .unwrap();
        assert_eq!(
            checkpoint.outcome(),
            ManagedGraphCacheCommitOutcome::Pending
        );
        assert!(checkpoint.committed_receipt().is_none());
        assert!(checkpoint.plan().target().exists());
        std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(
            load_managed_graph_cache_commit_checkpoint(&path)
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_intent_write_failure_prevents_cache_publication() {
        let fixture = Fixture::new();
        let path = checkpoint_directory(&fixture).join("cache-intent.json");
        let original = b"mock-existing-record";
        std::fs::write(&path, original).unwrap();
        let plan = fixture.plan(true).await;
        let files = fixture.create(&plan);
        assert!(
            commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
                .await
                .is_err()
        );
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(plan.target().exists());
        assert!(
            plan.creations()
                .iter()
                .all(|document| document.path.exists())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn published_checkpoints_revalidate_file_and_cache_handoff_in_both_branches() {
        use crate::unlink::transaction::{
            load_prepared_managed_graph_checkpoint, load_published_managed_graph_checkpoint,
            save_prepared_managed_graph_checkpoint, save_published_managed_graph_checkpoint,
        };
        use std::os::unix::fs::PermissionsExt;
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let directory = fixture.root.join("recovery");
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
            let prepared_path = directory.join("prepared.json");
            let published_path = directory.join("published.json");
            let committed_path = directory.join("committed.json");
            let plan = fixture.plan(synchronized).await;
            save_prepared_managed_graph_checkpoint(&prepared_path, &plan)
                .await
                .unwrap();
            let files = fixture.create(&plan);
            assert!(
                load_prepared_managed_graph_checkpoint(&prepared_path)
                    .await
                    .is_err()
            );
            assert!(
                save_published_managed_graph_checkpoint(&published_path, &plan, &[], None)
                    .await
                    .is_err()
            );
            assert!(!published_path.exists());
            save_published_managed_graph_checkpoint(&published_path, &plan, &files, None)
                .await
                .unwrap();
            assert_eq!(
                std::fs::metadata(&published_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            drop(plan);
            drop(files);
            let checkpoint = load_published_managed_graph_checkpoint(&published_path)
                .await
                .unwrap();
            assert!(checkpoint.cache_receipt().is_none());
            let receipt =
                commit_cached_managed_profile_graph(checkpoint.plan(), checkpoint.files())
                    .await
                    .unwrap();
            save_published_managed_graph_checkpoint(
                &committed_path,
                checkpoint.plan(),
                checkpoint.files(),
                Some(&receipt),
            )
            .await
            .unwrap();
            if receipt.cache_changed() {
                // A stale pre-commit record cannot guess the cache commit from current files.
                assert!(
                    load_published_managed_graph_checkpoint(&published_path)
                        .await
                        .is_err()
                );
            }
            drop(receipt);
            drop(checkpoint);
            let checkpoint = load_published_managed_graph_checkpoint(&committed_path)
                .await
                .unwrap();
            assert!(checkpoint.cache_receipt().is_some());
            assert_eq!(checkpoint.plan().target(), fixture.root.join("Copy.conf"));
            assert_eq!(
                checkpoint.files().len(),
                checkpoint.plan().creations().len() + 1
            );
            assert!(
                load_prepared_managed_graph_checkpoint(&committed_path)
                    .await
                    .is_err()
            );
            assert!(
                load_published_managed_graph_checkpoint(&prepared_path)
                    .await
                    .is_err()
            );
            let original_record = std::fs::read(&committed_path).unwrap();
            assert!(
                save_published_managed_graph_checkpoint(
                    &committed_path,
                    checkpoint.plan(),
                    checkpoint.files(),
                    checkpoint.cache_receipt()
                )
                .await
                .is_err()
            );
            assert_eq!(std::fs::read(&committed_path).unwrap(), original_record);
            let file = &checkpoint.files()[0].path;
            let original = std::fs::read(file).unwrap();
            let retained = file.with_extension("retained");
            std::fs::rename(file, &retained).unwrap();
            std::fs::write(file, &original).unwrap();
            // Identical bytes in a different inode do not inherit this transaction's identity.
            assert!(
                load_published_managed_graph_checkpoint(&committed_path)
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(file).unwrap(), original);
            assert!(retained.exists());
            assert_eq!(std::fs::read(&committed_path).unwrap(), original_record);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepared_checkpoint_is_private_durable_and_rechecks_original_sources() {
        use crate::unlink::transaction::{
            load_prepared_managed_graph_checkpoint, save_prepared_managed_graph_checkpoint,
        };
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let directory = fixture.root.join("recovery");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("prepared.json");
        let plan = fixture.plan(true).await;
        save_prepared_managed_graph_checkpoint(&path, &plan)
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!plan.target().exists());
        assert!(!fixture.cache.join("remote-cache.json").exists());
        let original_record = std::fs::read(&path).unwrap();
        assert!(
            save_prepared_managed_graph_checkpoint(&path, &plan)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), original_record);
        drop(plan);
        let restored = load_prepared_managed_graph_checkpoint(&path).await.unwrap();
        assert_eq!(restored.target(), fixture.root.join("Copy.conf"));
        std::fs::write(fixture.root.join("Child.conf"), "[Proxy]\nOne = reject\n").unwrap();
        assert!(load_prepared_managed_graph_checkpoint(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original_record);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepared_checkpoint_rejects_nonprivate_storage_and_invalid_records() {
        use crate::unlink::transaction::{
            load_prepared_managed_graph_checkpoint, save_prepared_managed_graph_checkpoint,
        };
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let directory = fixture.root.join("recovery");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = directory.join("prepared.json");
        let plan = fixture.plan(true).await;
        assert!(
            save_prepared_managed_graph_checkpoint(&path, &plan)
                .await
                .is_err()
        );
        assert!(!path.exists());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        save_prepared_managed_graph_checkpoint(&path, &plan)
            .await
            .unwrap();
        let original_record = std::fs::read(&path).unwrap();
        let alias = directory.join("alias.json");
        std::os::unix::fs::symlink("prepared.json", &alias).unwrap();
        assert!(
            load_prepared_managed_graph_checkpoint(&alias)
                .await
                .is_err()
        );
        let mut record: serde_json::Value = serde_json::from_slice(&original_record).unwrap();
        record["version"] = serde_json::json!(2);
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        let error = load_prepared_managed_graph_checkpoint(&path)
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Checkpoint version is unsupported");
        std::fs::write(&path, "{\"mock-secret\":").unwrap();
        let error = load_prepared_managed_graph_checkpoint(&path)
            .await
            .err()
            .unwrap();
        assert!(!error.to_string().contains("mock-secret"));
        std::fs::write(&path, original_record).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = load_prepared_managed_graph_checkpoint(&path)
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Checkpoint file must be private");
    }

    #[tokio::test]
    async fn serialized_graph_and_receipt_preserve_publication_and_restore_checks() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let plan = fixture.plan(synchronized).await;
            let encoded = serde_json::to_vec(&plan).unwrap();
            drop(plan);
            let plan: CachedManagedProfileGraphPreparation =
                serde_json::from_slice(&encoded).unwrap();
            verify_cached_managed_profile_graph(&plan).await.unwrap();
            let files = fixture.create(&plan);
            let receipt = commit_cached_managed_profile_graph(&plan, &files)
                .await
                .unwrap();
            let encoded_receipt = serde_json::to_vec(&receipt).unwrap();
            drop(receipt);
            drop(plan);
            let plan: CachedManagedProfileGraphPreparation =
                serde_json::from_slice(&encoded).unwrap();
            let receipt: ManagedLinkedCacheReceipt =
                serde_json::from_slice(&encoded_receipt).unwrap();
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&files),
            )
            .await
            .unwrap();
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Restored(&[]),
                )
                .await
                .is_err()
            );
            let original = std::fs::read(&files[0].path).unwrap();
            std::fs::write(&files[0].path, "[General]\nloglevel = debug\n").unwrap();
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Published(&files),
                )
                .await
                .is_err()
            );
            std::fs::write(&files[0].path, original).unwrap();
            for file in &files {
                std::fs::remove_file(&file.path).unwrap();
            }
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .unwrap();
            std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Restored(&[]),
                )
                .await
                .is_err()
            );
        }
    }

    struct Fixture {
        root: PathBuf,
        original: PathBuf,
        cache: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("spike-graph-seed-{:x}", rand::random::<u64>()));
            std::fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let original = root.join("Original.conf");
            let cache = root.join("cache");
            std::fs::create_dir(&cache).unwrap();
            std::fs::write(&original, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n").unwrap();
            std::fs::write(root.join("Child.conf"), "[Proxy]\nOne = direct\n").unwrap();
            Self {
                root,
                original,
                cache,
            }
        }

        async fn plan(&self, synchronized: bool) -> CachedManagedProfileGraphPreparation {
            let checked =
                preview::validate_cached_document(&self.original, &self.cache, None, None)
                    .await
                    .unwrap();
            prepare_cached_managed_profile_graph(
                &CachedManagedLinkedCopyRequest {
                    path: self.original.clone(),
                    cache_dir: self.cache.clone(),
                    installed_dir: None,
                    sections: if synchronized {
                        vec![LinkedProfileSection {
                            name: "Proxy".into(),
                            arg: None,
                        }]
                    } else {
                        vec![]
                    },
                    editable_sections: vec![LinkedProfileSection {
                        name: "General".into(),
                        arg: None,
                    }],
                    expected_binding: checked["binding"].as_str().unwrap().into(),
                },
                &self.root.join("Copy.conf"),
            )
            .await
            .unwrap()
        }

        fn add_independent_general(&self) {
            std::fs::write(&self.original, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\n#!include Child.conf #!MACOS-ONLY\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n").unwrap();
            std::fs::write(
                self.root.join("Child.conf"),
                "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
            )
            .unwrap();
        }

        fn create(
            &self,
            plan: &CachedManagedProfileGraphPreparation,
        ) -> Vec<crate::profile_source_edit::PublishedProfileSource> {
            self.create_count(plan, usize::MAX)
        }

        fn create_count(
            &self,
            plan: &CachedManagedProfileGraphPreparation,
            count: usize,
        ) -> Vec<crate::profile_source_edit::PublishedProfileSource> {
            use std::io::Write;
            plan.creations()
                .iter()
                .map(|document| (document.path.as_path(), document.source.as_str()))
                .chain(std::iter::once((plan.target(), plan.source())))
                .take(count)
                .map(|(path, source)| {
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .unwrap();
                    file.write_all(source.as_bytes()).unwrap();
                    crate::profile_source_edit::PublishedProfileSource {
                        path: path.into(),
                        identity: spike_fs::identity::file_identity(&file).unwrap().unwrap(),
                    }
                })
                .collect()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[tokio::test]
    async fn graph_finalization_after_file_creation_handles_all_cache_branches() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        for branch in ["missing", "existing", "independent"] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let original = std::fs::read(&fixture.original).unwrap();
            let upstream = remote_cache::cache_file(
                &fixture.cache,
                "include",
                "https://profiles.example.test/managed",
            );
            if branch == "existing" {
                std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
                std::fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
            }
            let plan = fixture.plan(branch != "independent").await;
            let receipts = fixture.create(&plan);
            let receipt = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                commit_cached_managed_profile_graph(&plan, &receipts),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(receipt.cache_changed(), branch == "missing");
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&receipts),
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
            if branch == "existing" {
                assert_eq!(
                    std::fs::read_to_string(&upstream).unwrap(),
                    "[Proxy]\nOne = reject\n"
                );
            }
            for file in receipts {
                std::fs::remove_file(file.path).unwrap();
            }
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn graph_finalization_rejects_incomplete_or_changed_files_without_publishing_cache() {
        for change in ["receipts", "candidate", "original"] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let plan = fixture.plan(true).await;
            let mut receipts = fixture.create(&plan);
            match change {
                "receipts" => {
                    receipts.pop();
                }
                "candidate" => {
                    std::fs::write(plan.target(), "# changed candidate\n").unwrap();
                }
                "original" => {
                    std::fs::write(&fixture.original, "# changed original\n").unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                commit_cached_managed_profile_graph(&plan, &receipts)
                    .await
                    .is_err(),
                "{change}"
            );
            assert!(!fixture.cache.join("remote-cache.json").exists());
            assert!(plan.target().exists());
            assert!(
                plan.creations()
                    .iter()
                    .all(|document| document.path.exists())
            );
        }
    }

    #[tokio::test]
    async fn graph_cache_handoff_checks_published_and_cleaned_files_in_both_cache_branches() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        for synchronized in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let original = std::fs::read(&fixture.original).unwrap();
            let plan = fixture.plan(synchronized).await;
            let stage = prepare_cached_managed_profile_graph_seed(&plan)
                .await
                .unwrap();
            let receipts = fixture.create(&plan);
            let receipt = if let Some(stage) = stage {
                stage.commit(&receipts).await.unwrap()
            } else {
                verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
                    .await
                    .unwrap()
            };
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&receipts),
            )
            .await
            .unwrap();
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Restored(&[])
                )
                .await
                .is_err()
            );
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Published(&[])
                )
                .await
                .is_err()
            );
            for file in &receipts {
                std::fs::remove_file(&file.path).unwrap();
            }
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
            assert_eq!(
                fixture.cache.join("remote-cache.json").exists(),
                synchronized
            );
        }
    }

    #[tokio::test]
    async fn graph_cache_handoff_rejects_changed_cache_and_foreign_original_identity() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        for change in ["cache", "original"] {
            let fixture = Fixture::new();
            let plan = fixture.plan(true).await;
            let stage = prepare_cached_managed_profile_graph_seed(&plan)
                .await
                .unwrap()
                .unwrap();
            let receipts = fixture.create(&plan);
            let receipt = stage.commit(&receipts).await.unwrap();
            match change {
                "cache" => {
                    let cache = CacheRead::open(&fixture.cache).await.unwrap();
                    let target = remote_cache::cache_file(
                        &cache.root,
                        "include",
                        "https://profiles.example.test/managed",
                    );
                    std::fs::write(target, "[Proxy]\nOne = reject\n").unwrap();
                }
                "original" => {
                    let replacement = fixture.root.join("Replacement.tmp");
                    std::fs::write(&replacement, std::fs::read(&fixture.original).unwrap())
                        .unwrap();
                    std::fs::rename(replacement, &fixture.original).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                verify_cached_managed_profile_graph_cache_handoff(
                    &plan,
                    &receipt,
                    ProfileSourceEditPhase::Published(&receipts)
                )
                .await
                .is_err(),
                "{change}"
            );
            assert!(plan.target().exists());
        }
    }

    #[tokio::test]
    async fn existing_cache_binding_uses_latest_upstream_without_overwriting_it() {
        use crate::profile_source_edit::ProfileSourceEditPhase;
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let upstream = remote_cache::cache_file(
            &fixture.cache,
            "include",
            "https://profiles.example.test/managed",
        );
        std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
        let latest = "[Proxy]\nOne = reject\n";
        std::fs::write(&upstream, latest).unwrap();
        let plan = fixture.plan(true).await;
        let receipts = fixture.create(&plan);
        let receipt = verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
            .await
            .unwrap();
        assert!(!receipt.cache_changed());
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Published(&receipts),
        )
        .await
        .unwrap();
        let loaded = preview::load_cached_sources(
            plan.target(),
            &fixture.cache,
            None,
            Some(receipt.candidate_binding()),
        )
        .await
        .unwrap();
        assert_ne!(
            profile_digest(&loaded.loaded.profile).unwrap(),
            plan.candidate_digest
        );
        assert_eq!(std::fs::read_to_string(&upstream).unwrap(), latest);
        assert!(!fixture.cache.join("remote-cache.json").exists());
    }

    #[tokio::test]
    async fn independent_cache_binding_requires_all_exact_created_files() {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(false).await;
        let receipts = fixture.create(&plan);
        let receipt = verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
            .await
            .unwrap();
        assert!(!receipt.cache_changed());
        assert_eq!(receipt.original_binding(), plan.seed.binding);
        assert!(
            verify_cached_managed_profile_graph_existing_cache(
                &plan,
                &receipts[..receipts.len() - 1]
            )
            .await
            .is_err()
        );
        std::fs::write(
            &plan.creations()[0].path,
            "# changed independent document\n",
        )
        .unwrap();
        assert!(
            verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
                .await
                .is_err()
        );
        assert!(plan.target().exists());
    }

    #[tokio::test]
    async fn existing_cache_binding_rejects_missing_and_invalid_upstream() {
        for invalid in [false, true] {
            let fixture = Fixture::new();
            let plan = fixture.plan(true).await;
            let receipts = fixture.create(&plan);
            if invalid {
                let upstream = remote_cache::cache_file(
                    &fixture.cache,
                    "include",
                    "https://profiles.example.test/managed",
                );
                std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
                std::fs::write(upstream, "[Proxy]\nOther = direct\n").unwrap();
            }
            assert!(
                verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
                    .await
                    .is_err()
            );
            assert!(plan.target().exists());
            assert!(!fixture.cache.join("remote-cache.json").exists());
        }
    }

    #[tokio::test]
    async fn graph_cache_commit_checks_actual_namespace_and_returns_live_bindings() {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let original = std::fs::read(&fixture.original).unwrap();
        let plan = fixture.plan(true).await;
        assert!(!plan.creations().is_empty());
        let prepared = prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .unwrap();
        let directory = prepared.generation.directory().to_owned();
        let receipts = fixture.create(&plan);
        let receipt = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            prepared.commit(&receipts),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(receipt.cache_changed());
        assert_eq!(
            CacheRead::open(&fixture.cache).await.unwrap().root,
            directory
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
            plan.target(),
            &fixture.cache,
            None,
            Some(receipt.candidate_binding()),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(plan.target()).unwrap(),
            plan.source()
        );
        for document in plan.seed_documents() {
            let target =
                remote_cache::cache_file(&directory, "include", document.path.to_str().unwrap());
            assert_eq!(std::fs::read_to_string(target).unwrap(), document.source);
        }
    }

    #[tokio::test]
    async fn failed_graph_cache_commit_discards_stage_but_keeps_caller_files() {
        for change in ["receipts", "candidate", "local", "seed", "original"] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let plan = fixture.plan(true).await;
            let prepared = prepare_cached_managed_profile_graph_seed(&plan)
                .await
                .unwrap()
                .unwrap();
            let directory = prepared.generation.directory().to_owned();
            let mut receipts = fixture.create(&plan);
            match change {
                "receipts" => {
                    receipts.pop();
                }
                "candidate" => {
                    std::fs::write(plan.target(), "# changed candidate\n").unwrap();
                }
                "local" => {
                    let target = &plan.creations()[0].path;
                    let replacement = fixture.root.join("Replacement.tmp");
                    std::fs::write(&replacement, std::fs::read(target).unwrap()).unwrap();
                    std::fs::rename(replacement, target).unwrap();
                }
                "seed" => {
                    let target =
                        remote_cache::cache_file(&directory, "include", &prepared.upstream);
                    std::fs::write(target, "# changed seed\n").unwrap();
                }
                "original" => {
                    std::fs::write(&fixture.original, "# changed original\n").unwrap();
                }
                _ => unreachable!(),
            }
            assert!(prepared.commit(&receipts).await.is_err(), "{change}");
            assert!(!directory.exists(), "{change}");
            assert!(
                !fixture.cache.join("remote-cache.json").exists(),
                "{change}"
            );
            assert!(plan.target().exists(), "{change}");
            assert!(
                plan.creations()
                    .iter()
                    .all(|document| document.path.exists()),
                "{change}"
            );
        }
    }

    #[tokio::test]
    async fn seed_stage_contains_conditional_graph_and_drop_does_not_publish() {
        let fixture = Fixture::new();
        let plan = fixture.plan(true).await;
        let prepared = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            prepare_cached_managed_profile_graph_seed(&plan),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        prepared.verify().unwrap();
        let directory = prepared.generation.directory().to_path_buf();
        let root_cache = remote_cache::cache_file(&directory, "include", &prepared.upstream);
        assert_eq!(
            std::fs::read_to_string(&root_cache).unwrap(),
            plan.upstream_seed()
        );
        for document in plan.seed_documents() {
            let target =
                remote_cache::cache_file(&directory, "include", document.path.to_str().unwrap());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), document.source);
        }
        assert!(!plan.target().exists());
        for document in plan.creations() {
            std::fs::write(&document.path, &document.source).unwrap();
        }
        std::fs::write(plan.target(), plan.source()).unwrap();
        let checked = preview::validate_cached_document(plan.target(), &directory, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        std::fs::remove_file(plan.target()).unwrap();
        for document in plan.creations() {
            std::fs::remove_file(&document.path).unwrap();
        }
        std::fs::write(&root_cache, "# changed private seed\n").unwrap();
        assert!(prepared.verify().is_err());
        drop(prepared);
        assert!(!directory.exists());
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert!(!plan.target().exists());
        assert!(
            plan.creations()
                .iter()
                .all(|document| !document.path.exists())
        );
    }

    #[tokio::test]
    async fn independent_graph_and_existing_upstream_do_not_stage_seeds() {
        let fixture = Fixture::new();
        let plan = fixture.plan(false).await;
        assert!(
            prepare_cached_managed_profile_graph_seed(&plan)
                .await
                .unwrap()
                .is_none()
        );
        let target = remote_cache::cache_file(
            &fixture.cache,
            "include",
            "https://profiles.example.test/managed",
        );
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let existing = "[Proxy]\nOne = reject\n";
        std::fs::write(&target, existing).unwrap();
        let plan = fixture.plan(true).await;
        assert!(
            prepare_cached_managed_profile_graph_seed(&plan)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), existing);
        assert!(!fixture.cache.join("remote-cache.json").exists());
    }

    #[tokio::test]
    async fn changed_source_invalidates_private_seed_without_removing_source() {
        let fixture = Fixture::new();
        let plan = fixture.plan(true).await;
        let prepared = prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .unwrap();
        let directory = prepared.generation.directory().to_path_buf();
        let child = fixture.root.join("Child.conf");
        let changed = "[Proxy]\nOne = reject\n";
        std::fs::write(&child, changed).unwrap();
        assert!(prepared.verify().is_err());
        drop(prepared);
        assert!(!directory.exists());
        assert_eq!(std::fs::read_to_string(child).unwrap(), changed);
    }
}
