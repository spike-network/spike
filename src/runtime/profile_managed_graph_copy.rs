//! Separate local editing and remote seed graphs for managed conversion.

use super::*;

/// Bound text preparation only. This does not authorize file/cache publication.
pub struct CachedManagedProfileGraphPreparation {
    target: PathBuf,
    seed: CachedProfileSectionGraphPreparation,
    independent: Option<CachedProfileSectionGraphPreparation>,
    source: String,
    upstream_seed: String,
    seed_documents: Vec<profile::PlannedLinkedSectionDocument>,
    candidate_digest: String,
    candidate_conditions: String,
}

impl CachedManagedProfileGraphPreparation {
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
    };
    let candidate = check_candidate(&cached, &prepared).await?;
    prepared.candidate_digest = profile_digest(&candidate)?;
    prepared.candidate_conditions = include_conditions_digest(&candidate)?;
    verify_cached_managed_profile_graph(&prepared).await?;
    Ok(prepared)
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
        super::super::profile_source_edit::ProfileSourceEditPhase::Original,
    )
    .await
}

/// Verify native files and the private seeded candidate. This does not publish
/// cache state or certify the candidate's actual cache/runtime binding.
pub async fn verify_cached_managed_profile_graph_phase(
    plan: &CachedManagedProfileGraphPreparation,
    phase: super::super::profile_source_edit::ProfileSourceEditPhase<'_>,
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
    super::graph_copy::verify_created_files(folder, &files, &phase)?;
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
    super::graph_copy::verify_created_files(folder, &files, &phase)?;
    Ok(())
}
