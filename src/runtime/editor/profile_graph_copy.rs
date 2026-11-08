//! Same-folder graph copies retain their original configuration unchanged.

use super::super::profile_source_edit::ProfileSourceEditPhase;
use super::*;

pub struct CachedProfileGraphCopyPreparation {
    origin: CachedProfileSectionGraphPreparation,
    target: PathBuf,
    preview: SectionGraphPreview,
}

impl CachedProfileGraphCopyPreparation {
    pub fn target(&self) -> &Path {
        &self.target
    }
    pub fn source(&self) -> &str {
        &self.origin.graph.root.source
    }
    pub fn creations(&self) -> &[profile::PlannedLinkedSectionDocument] {
        &self.origin.graph.new_documents
    }
}

/// Prepare a fully independent configuration graph in the original folder.
/// This creates no files, does not copy account state, and does not activate it.
pub async fn prepare_cached_profile_graph_copy(
    path: &Path,
    target: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
) -> Result<CachedProfileGraphCopyPreparation> {
    prepare_cached_linked_graph_copy(
        path,
        target,
        cache_dir,
        installed_dir,
        &[],
        expected_binding,
    )
    .await
}

/// Prepare a new root with selected sections synchronized and all other include
/// sections copied independently. Nonempty synchronization requires a valid original.
pub async fn prepare_cached_linked_graph_copy(
    path: &Path,
    target: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    synchronized: &[LinkedProfileSection],
    expected_binding: Option<&str>,
) -> Result<CachedProfileGraphCopyPreparation> {
    ensure!(synchronized.len() <= 128, "Too many synchronized sections");
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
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
        "Graph copy requires a new configuration in the original folder"
    );
    let target = folder.join(
        target
            .file_name()
            .ok_or_else(|| anyhow!("Graph copy name is unavailable"))?,
    );
    let physical = profile::parse_str(
        &String::from_utf8(super::super::profile_import::read_file(&cached.root)?)?,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Cannot inspect the original configuration"))?;
    if !synchronized.is_empty() {
        let validation = preview::validate_cached_document(
            path,
            cache_dir,
            installed_dir,
            Some(&cached.binding),
        )
        .await?;
        ensure!(
            validation["valid"] == true,
            "Original configuration is invalid"
        );
    }
    let mut seen = BTreeSet::new();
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
        .filter(|section| seen.insert(section.clone()))
        .filter(|section| !synchronized.contains(section))
        .collect();
    let mut origin = prepare_cached_profile_sections_graph(
        path,
        cache_dir,
        installed_dir,
        &sections,
        Some(&cached.binding),
    )
    .await?;
    if !synchronized.is_empty() {
        let reference = cached
            .root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("Original filename cannot be represented"))?;
        origin.graph.root.source =
            profile::linked_profile_graph_copy(&origin.graph.root.source, reference, synchronized)
                .map_err(anyhow::Error::msg)?;
        ensure!(
            origin.graph.root.source.len() <= 8 * 1024 * 1024
                && origin
                    .graph
                    .new_documents
                    .iter()
                    .fold(origin.graph.root.source.len(), |size, document| size
                        .saturating_add(document.source.len()))
                    <= 32 * 1024 * 1024,
            "Linked graph copy exceeds its source size limit"
        );
    }
    let preview = check_section_graph_candidate_at(
        &cached,
        &origin.sources,
        &origin.graph,
        installed_dir,
        &target,
    )
    .await?;
    let prepared = CachedProfileGraphCopyPreparation {
        origin,
        target,
        preview,
    };
    verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Original).await?;
    Ok(prepared)
}

fn verify_files(
    prepared: &CachedProfileGraphCopyPreparation,
    phase: &ProfileSourceEditPhase<'_>,
) -> Result<()> {
    ensure!(
        super::super::profile_file_management::fingerprint(
            &prepared.origin.root_fingerprint.path,
            None
        )? == prepared.origin.root_fingerprint,
        "Graph copy original identity or contents changed"
    );
    let files: Vec<_> = std::iter::once((prepared.target.as_path(), prepared.source()))
        .chain(
            prepared
                .creations()
                .iter()
                .map(|document| (document.path.as_path(), document.source.as_str())),
        )
        .collect();
    let folder = prepared
        .origin
        .graph
        .root
        .path
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    verify_created_files(folder, &files, phase)
}

pub(super) fn verify_created_files(
    folder: &Path,
    files: &[(&Path, &str)],
    phase: &ProfileSourceEditPhase<'_>,
) -> Result<()> {
    let receipts = match phase {
        ProfileSourceEditPhase::Original => None,
        ProfileSourceEditPhase::Published(receipts) => Some(*receipts),
        ProfileSourceEditPhase::Restored(receipts) => {
            ensure!(
                receipts.is_empty(),
                "Graph copy restoration does not replace the original"
            );
            None
        }
    };
    let identities: BTreeMap<_, _> = receipts
        .unwrap_or_default()
        .iter()
        .map(|receipt| (receipt.path.as_path(), receipt.identity))
        .collect();
    let expected: BTreeSet<_> = files.iter().map(|(path, _)| *path).collect();
    ensure!(expected.len() == files.len(), "Graph copy paths conflict");
    if let Some(receipts) = receipts {
        ensure!(
            identities.len() == receipts.len()
                && identities.keys().copied().eq(expected.into_iter()),
            "Graph copy publication identities do not match its files"
        );
    }
    ensure!(
        folder.canonicalize()?.as_path() == folder,
        "Graph copy folder changed"
    );
    for &(path, source) in files {
        ensure!(path.parent() == Some(folder), "Graph copy folder changed");
        if receipts.is_some() {
            ensure!(
                std::fs::symlink_metadata(path)?.is_file(),
                "Graph copy must be a regular file"
            );
            ensure!(
                super::super::profile_file_management::fingerprint(path, Some(source.as_bytes()))?
                    .identity
                    == Some(identities[path]),
                "Graph copy publication identity changed"
            );
        } else {
            ensure!(
                std::fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Graph copy file must not exist in this phase"
            );
        }
    }
    Ok(())
}

/// Validate original inputs plus all exclusively created files for this phase.
/// This grants neither cleanup authority nor crash recovery or activation.
pub async fn verify_cached_profile_graph_copy(
    prepared: &CachedProfileGraphCopyPreparation,
    phase: ProfileSourceEditPhase<'_>,
) -> Result<String> {
    verify_files(prepared, &phase)?;
    let origin = load_section_graph_sources(&prepared.origin).await?;
    let paths: BTreeSet<_> = prepared.preview.dependencies.keys().cloned().collect();
    ensure!(
        dependency_fingerprints(&paths)? == prepared.preview.dependencies,
        "Graph copy original dependencies changed"
    );
    let binding = if matches!(phase, ProfileSourceEditPhase::Published(_)) {
        let current = preview::load_cached_sources(
            &prepared.target,
            &prepared.origin.cache_dir,
            prepared.origin.installed_dir.as_deref(),
            None,
        )
        .await?;
        ensure!(
            current.lease.root == prepared.origin.cache_generation,
            "Graph copy cache generation changed"
        );
        ensure!(
            profile_digest(&current.loaded.profile)? == prepared.preview.candidate_digest
                && include_conditions_digest(&current.loaded.profile)?
                    == prepared.preview.candidate_conditions,
            "Graph copy loaded namespace changed"
        );
        let mut options = preview::resource_expand_options(
            &current,
            prepared.origin.installed_dir.as_deref(),
            &[],
        )
        .await?;
        options.retain_local_texts = true;
        let mut resources = BTreeSet::new();
        ensure!(
            rule_digest(
                &current.loaded.profile,
                &prepared.target,
                &mut options,
                &mut resources
            )? == prepared.preview.expanded_rule_digest,
            "Graph copy loaded rule resources changed"
        );
        ensure!(
            resources.iter().all(|path| prepared
                .preview
                .dependencies
                .contains_key(&dependency_path(path, &current.lease.root))),
            "Graph copy acquired an unbound resource"
        );
        current.binding
    } else {
        let candidate = check_section_graph_candidate_at(
            &origin,
            &prepared.origin.sources,
            &prepared.origin.graph,
            prepared.origin.installed_dir.as_deref(),
            &prepared.target,
        )
        .await?;
        ensure!(
            candidate == prepared.preview,
            "Graph copy candidate changed"
        );
        origin.binding
    };
    load_section_graph_sources(&prepared.origin).await?;
    ensure!(
        dependency_fingerprints(&paths)? == prepared.preview.dependencies,
        "Graph copy original dependencies changed"
    );
    verify_files(prepared, &phase)?;
    Ok(binding)
}
