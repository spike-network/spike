//! Cache-only unlink plans and verification around a native file transaction.

use crate::profile::{self, LinkedProfileSection, ParseOptions, PolicyFileEdit, Profile};
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache, remote_include};
use crate::section::preview;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

mod verification;
use verification::*;

#[cfg(any(unix, windows))]
mod checkpoint_storage;
mod managed_graph_checkpoint;
#[cfg(any(unix, windows))]
pub use managed_graph_checkpoint::{
    ManagedGraphCacheCommitCheckpoint, ManagedGraphCacheCommitOutcome, ManagedGraphCheckpointKind,
    ManagedGraphCreationCheckpoint, ManagedGraphPublicationCheckpoint,
    ManagedGraphRollbackCheckpoint, PublishedManagedGraphCheckpoint,
    begin_managed_graph_checkpoint_rollback, load_managed_graph_cache_commit_checkpoint,
    load_managed_graph_creation_checkpoint, load_managed_graph_publication_checkpoint,
    load_managed_graph_rollback_checkpoint, load_managed_graph_rollback_cleanup_checkpoint,
    load_prepared_managed_graph_checkpoint, load_published_managed_graph_checkpoint,
    save_managed_graph_creation_checkpoint, save_managed_graph_publication_checkpoint,
    save_managed_graph_rollback_checkpoint, save_prepared_managed_graph_checkpoint,
    save_published_managed_graph_checkpoint,
};

#[cfg(any(unix, windows))]
pub use managed_graph_copy::commit_cached_managed_profile_graph_with_checkpoint;
#[cfg(any(unix, windows))]
pub use managed_graph_copy::verify_cached_managed_profile_graph_rollback;
#[cfg(any(unix, windows))]
pub use managed_graph_copy::verify_cached_managed_profile_graph_rollback_complete;

mod managed_cache;
pub use managed_cache::{
    ManagedLinkedCacheReceipt, PreparedManagedLinkedCache, prepare_cached_managed_linked_cache,
};

mod graph_copy;
pub use graph_copy::{
    CachedProfileGraphCopyPreparation, prepare_cached_linked_graph_copy,
    prepare_cached_profile_graph_copy, verify_cached_profile_graph_copy,
};

mod named_tunnel_copy_save;
pub(crate) use named_tunnel_copy_save::CopyReplacementFilePlan;
pub use named_tunnel_copy_save::{
    CachedNamedTunnelCopyGraphSources, NamedTunnelCopyEditorSource, PreparedNamedTunnelCopySave,
    prepare_cached_named_tunnel_copy_graph_sources,
};

#[doc(hidden)]
pub struct CopiedNamedTunnelProxyGraphDraft {
    pub definition: profile::ProxyDefinition,
    pub sources: preview::CachedNamedTunnelProxySources,
    pub graph: CachedNamedTunnelCopyGraphSources,
}

#[doc(hidden)]
pub enum NamedTunnelProxyCopyDraft {
    Inline(Box<preview::CopiedNamedTunnelProxyDraft>),
    Graph(Box<CopiedNamedTunnelProxyGraphDraft>),
}

/// A joint candidate, not publication approval or an immutable save receipt.
#[doc(hidden)]
pub struct NamedTunnelCopyKeystoreDraftPlan {
    pub plan: crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan,
    pub shared_references: Vec<profile::KeystoreReferenceChange>,
    candidate: remote_include::ProfileWithDocuments,
}

/// Keep materializable copies inline; preserve conditional and module include
/// structure in the graph path. Selection never relies on error messages.
pub async fn prepare_named_tunnel_proxy_copy(
    path: &Path,
    proxy_path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    definition: profile::ProxyDefinition,
) -> Result<NamedTunnelProxyCopyDraft> {
    let section = if definition.protocol.eq_ignore_ascii_case("wireguard") {
        "WireGuard"
    } else if definition.protocol.eq_ignore_ascii_case("tailscale") {
        "Tailscale"
    } else {
        return Err(anyhow!("Independent copy requires a named tunnel node"));
    };
    let name = profile::proxy_editor_presentation(&definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    let cached = preview::load_cached_sources(path, cache_dir, installed_dir, None).await?;
    let (original, _) = include_source_documents(&cached)?;
    let mut requires_graph = original.include_requirements.iter().any(|scope| {
        scope.section == section && scope.section_arg.as_deref() == Some(name.as_str())
    });
    if section == "WireGuard" && !requires_graph {
        let modules = preview::prepare_bound_editor_modules(original, &cached.root, installed_dir)?;
        for declaration in modules.sources {
            let text = String::from_utf8(spike_profile_files::read::read_file(
                &declaration.source.path,
            )?)?;
            let loaded = profile::parse_module_source_with_arguments(
                &text,
                &declaration.source.path,
                &ParseOptions::default(),
                &declaration.arguments,
            )
            .map_err(|_| anyhow!("Copy module source is invalid"))?;
            if !loaded.expanded_includes.is_empty()
                && loaded
                    .sections_named(section)
                    .any(|block| block.arg.as_deref() == Some(name.as_str()))
            {
                requires_graph = true;
                break;
            }
        }
    }
    let draft = if requires_graph {
        NamedTunnelProxyCopyDraft::Graph(Box::new(
            prepare_copied_named_tunnel_proxy_graph(
                path,
                proxy_path,
                cache_dir,
                installed_dir,
                definition,
            )
            .await?,
        ))
    } else {
        NamedTunnelProxyCopyDraft::Inline(Box::new(
            preview::prepare_copied_named_tunnel_proxy(
                path,
                proxy_path,
                cache_dir,
                installed_dir,
                definition,
            )
            .await?,
        ))
    };
    preview::load_cached_sources(path, cache_dir, installed_dir, Some(&cached.binding)).await?;
    Ok(draft)
}

/// Allocate a copy reference using the existing node namespace rules, then
/// bind its complete original graph. Nothing is written or activated.
pub async fn prepare_copied_named_tunnel_proxy_graph(
    path: &Path,
    proxy_path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    mut definition: profile::ProxyDefinition,
) -> Result<CopiedNamedTunnelProxyGraphDraft> {
    let original_name = profile::proxy_editor_presentation(&definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    definition
        .parameters
        .retain(|(key, _)| !key.eq_ignore_ascii_case("section-name"));
    let allocated = preview::prepare_new_named_tunnel_proxy(
        path,
        proxy_path,
        cache_dir,
        installed_dir,
        definition,
    )
    .await?;
    let sources = if let Some(cached) = allocated.cached_sources {
        cached
    } else {
        preview::read_cached_named_tunnel_proxy_sources(
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            &allocated.definition,
            None,
        )
        .await?
    };
    let graph = prepare_cached_named_tunnel_copy_graph_sources(
        path,
        cache_dir,
        installed_dir,
        &LinkedProfileSection {
            name: sources.sources.section.clone(),
            arg: Some(original_name),
        },
        &sources.sources.name,
        Some(&sources.namespace_binding),
    )
    .await?;
    Ok(CopiedNamedTunnelProxyGraphDraft {
        definition: allocated.definition,
        sources,
        graph,
    })
}

mod managed_graph_copy;
pub use managed_graph_copy::{
    CachedManagedProfileGraphPreparation, PreparedManagedProfileGraphSeed,
    commit_cached_managed_profile_graph, prepare_cached_managed_profile_graph,
    prepare_cached_managed_profile_graph_seed, verify_cached_managed_profile_graph,
    verify_cached_managed_profile_graph_cache_handoff,
    verify_cached_managed_profile_graph_creation,
    verify_cached_managed_profile_graph_existing_cache, verify_cached_managed_profile_graph_phase,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedProfileUnlinkPlan {
    pub requested_path: PathBuf,
    pub cache_dir: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub section: LinkedProfileSection,
    pub document: PolicyFileEdit,
    pub root_fingerprint: crate::file::management::ProfileFileFingerprint,
    pub namespace_binding: String,
    pub cache_generation: PathBuf,
    pub source_documents: Vec<PolicyFileEdit>,
    pub dependencies: BTreeMap<PathBuf, Option<String>>,
    pub candidate_digest: String,
    pub expanded_rule_digest: String,
}

/// Bound, non-publishing preparation for copying a detached original.
/// Fields stay private: a candidate string is not a publication receipt.
pub struct CachedProfileMaterializationPlan {
    plans: Vec<CachedProfileUnlinkPlan>,
    source: String,
}

/// Cache-bound source graph preparation with namespace/resource preview, not a
/// file publication plan or proof of runtime/network behavior.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedProfileSectionGraphPreparation {
    requested_path: PathBuf,
    cache_dir: PathBuf,
    installed_dir: Option<PathBuf>,
    binding: String,
    cache_generation: PathBuf,
    sources: Vec<PolicyFileEdit>,
    graph: profile::LinkedSectionGraphPlan,
    preview: SectionGraphPreview,
    root_fingerprint: crate::file::management::ProfileFileFingerprint,
}

pub enum CachedProfileSectionUnlinkPreparation {
    Inline(Box<CachedProfileUnlinkPlan>),
    Graph(Box<CachedProfileSectionGraphPreparation>),
}

/// Keep ordinary unlinking inline; conditional includes need their source graph.
pub async fn prepare_cached_profile_section_unlink(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    section: &LinkedProfileSection,
    expected_binding: Option<&str>,
) -> Result<CachedProfileSectionUnlinkPreparation> {
    preview::validate_editor_section(&section.name, section.arg.as_deref())?;
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    let (original, _) = include_source_documents(&cached)?;
    let conditional = original
        .include_requirements
        .iter()
        .any(|scope| scope.section == section.name && scope.section_arg == section.arg);
    if conditional {
        Ok(CachedProfileSectionUnlinkPreparation::Graph(Box::new(
            prepare_cached_profile_section_graph(
                path,
                cache_dir,
                installed_dir,
                section,
                Some(&cached.binding),
            )
            .await?,
        )))
    } else {
        Ok(CachedProfileSectionUnlinkPreparation::Inline(Box::new(
            plan_cached_profile_unlink(
                path,
                cache_dir,
                installed_dir,
                section,
                Some(&cached.binding),
            )
            .await?,
        )))
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SectionGraphPreview {
    original_digest: String,
    original_conditions: String,
    candidate_digest: String,
    candidate_conditions: String,
    expanded_rule_digest: String,
    dependencies: BTreeMap<PathBuf, Option<String>>,
}

impl CachedProfileSectionGraphPreparation {
    pub fn graph(&self) -> &profile::LinkedSectionGraphPlan {
        &self.graph
    }

    pub fn source_documents(&self) -> &[PolicyFileEdit] {
        &self.sources
    }

    pub fn root_fingerprint(&self) -> &crate::file::management::ProfileFileFingerprint {
        &self.root_fingerprint
    }
}

/// Bind a selected section's local/remote graph without fetching or creating
/// files. Generated dependency copies use .dconf, not profile-list entries.
pub async fn prepare_cached_profile_section_graph(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    section: &LinkedProfileSection,
    expected_binding: Option<&str>,
) -> Result<CachedProfileSectionGraphPreparation> {
    prepare_cached_profile_sections_graph(
        path,
        cache_dir,
        installed_dir,
        std::slice::from_ref(section),
        expected_binding,
    )
    .await
}

/// Prepare a joint source graph for multiple independent sections, without
/// writing the original or any generated dependency documents.
pub async fn prepare_cached_profile_sections_graph(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    sections: &[LinkedProfileSection],
    expected_binding: Option<&str>,
) -> Result<CachedProfileSectionGraphPreparation> {
    prepare_cached_profile_sections_graph_kind(
        path,
        cache_dir,
        installed_dir,
        sections,
        expected_binding,
        false,
    )
    .await
}

async fn prepare_cached_profile_sections_graph_kind(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    sections: &[LinkedProfileSection],
    expected_binding: Option<&str>,
    managed_conversion: bool,
) -> Result<CachedProfileSectionGraphPreparation> {
    ensure!(
        (managed_conversion || !sections.is_empty())
            && sections.len() <= 128
            && sections.iter().collect::<BTreeSet<_>>().len() == sections.len(),
        "Section graph requires unique bounded sections"
    );
    for section in sections {
        preview::validate_editor_section(&section.name, section.arg.as_deref())?;
    }
    ensure!(
        path.is_absolute(),
        "Section graph requires an absolute configuration path"
    );
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    validate_unlink_root(&cached.root, cache_dir, &cached.lease.root, installed_dir)?;
    let (original, sources) = include_source_documents(&cached)?;
    let root_source = &sources
        .iter()
        .find(|source| source.path == cached.root)
        .ok_or_else(|| anyhow!("Original configuration source is missing"))?
        .original;
    let physical = profile::parse_str(
        root_source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Cannot inspect the linked configuration"))?;
    ensure!(
        managed_conversion
            || !physical
                .meta
                .iter()
                .any(|meta| meta.key == "MANAGED-CONFIG"),
        "Convert the managed configuration before unlinking a section"
    );
    for section in sections {
        ensure!(
            physical
                .sections
                .iter()
                .filter(|block| block.name == section.name && block.arg == section.arg)
                .flat_map(|block| &block.entries)
                .any(|entry| matches!(entry, profile::Entry::Include { .. })),
            "The selected section is no longer synchronized"
        );
    }
    let folder = cached
        .root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let id = format!("{:032x}", rand::random::<u128>());
    let mut composed = None;
    for (section_index, section) in sections.iter().enumerate() {
        let destinations = sources
            .iter()
            .filter(|document| document.path != cached.root)
            .enumerate()
            .map(|(index, document)| {
                (
                    document.path.clone(),
                    folder.join(format!("spike-section-{id}-{section_index}-{index}.dconf")),
                )
            })
            .collect();
        let mut graph = crate::unlink::materialize::plan_unlinked_section_graph(
            &cached.root,
            &sources,
            section,
            &destinations,
        )?;
        for document in &mut graph.new_documents {
            let source = sources
                .iter()
                .find(|source| source.path == document.origin)
                .ok_or_else(|| anyhow!("Section graph resource origin is unavailable"))?;
            let physical = profile::parse_str(
                &source.original,
                &ParseOptions {
                    expand_includes: false,
                    keep_comments: true,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Section graph resource origin is invalid"))?;
            document.source = crate::unlink::materialize::relocate_section_resources(
                &original,
                &physical,
                section,
                &cached.root,
                &document.source,
                Some(&document.origin),
            )?;
        }
        composed = Some(match composed {
            Some(previous) => profile::merge_linked_section_graphs(vec![previous, graph])
                .map_err(anyhow::Error::msg)?,
            None => graph,
        });
    }
    let graph = if let Some(graph) = composed {
        graph
    } else {
        ensure!(
            managed_conversion
                && !physical
                    .sections
                    .iter()
                    .flat_map(|section| &section.entries)
                    .any(|entry| matches!(entry, profile::Entry::Include { .. })),
            "Section graph selection is empty"
        );
        profile::LinkedSectionGraphPlan {
            root: profile::PolicyFileEdit {
                path: cached.root.clone(),
                original: root_source.clone(),
                source: root_source.clone(),
            },
            new_documents: Vec::new(),
        }
    };
    ensure!(
        graph
            .new_documents
            .iter()
            .fold(graph.root.source.len(), |size, document| size
                .saturating_add(document.source.len()))
            <= 32 * 1024 * 1024,
        "Relocated section graph exceeds the aggregate size limit"
    );
    let preview = check_section_graph_candidate(&cached, &sources, &graph, installed_dir).await?;
    let root_fingerprint = crate::file::management::fingerprint(
        &graph.root.path,
        Some(graph.root.original.as_bytes()),
    )?;
    let prepared = CachedProfileSectionGraphPreparation {
        requested_path: path.into(),
        cache_dir: cache_dir.into(),
        installed_dir: installed_dir.map(Path::to_path_buf),
        binding: cached.binding.clone(),
        cache_generation: cached.lease.root.clone(),
        sources,
        graph,
        preview,
        root_fingerprint,
    };
    verify_cached_profile_section_graph(&prepared).await?;
    Ok(prepared)
}

/// Recheck the original inputs only. Success does not authorize publishing the
/// generated texts or certify complete candidate resource semantics.
pub async fn verify_cached_profile_section_graph_sources(
    prepared: &CachedProfileSectionGraphPreparation,
) -> Result<()> {
    load_section_graph_sources(prepared).await?;
    Ok(())
}

/// Recheck the original inputs and in-memory candidate. This does not authorize
/// publication or verify a published file identity or runtime reload.
pub async fn verify_cached_profile_section_graph(
    prepared: &CachedProfileSectionGraphPreparation,
) -> Result<()> {
    verify_section_graph_files(
        prepared,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
    )?;
    let cached = load_section_graph_sources(prepared).await?;
    let preview = check_section_graph_candidate(
        &cached,
        &prepared.sources,
        &prepared.graph,
        prepared.installed_dir.as_deref(),
    )
    .await?;
    ensure!(
        preview == prepared.preview,
        "Section graph candidate or dependencies changed"
    );
    Ok(())
}

/// Verify physical files as a group. Identities come from the native publisher;
/// this does not grant write/cleanup authority or validate a runtime reload.
pub fn verify_section_graph_files(
    prepared: &CachedProfileSectionGraphPreparation,
    phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<()> {
    use crate::profile_source_edit::{
        ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource,
    };
    let root = &prepared.graph.root;
    ensure!(
        prepared.requested_path.canonicalize().ok().as_ref() == Some(&root.path),
        "Section graph root path changed"
    );
    let folder = root
        .path
        .parent()
        .ok_or_else(|| anyhow!("Section graph folder is unavailable"))?;
    let (receipts, restored) = match &phase {
        ProfileSourceEditPhase::Original => (None, false),
        ProfileSourceEditPhase::Published(receipts) => (Some(*receipts), false),
        ProfileSourceEditPhase::Restored(receipts) => (Some(*receipts), true),
    };
    let identities: BTreeMap<_, _> = receipts
        .unwrap_or_default()
        .iter()
        .map(|receipt| (&receipt.path, receipt.identity))
        .collect();
    if let Some(receipts) = receipts {
        let mut expected = BTreeSet::new();
        if root.original != root.source {
            expected.insert(&root.path);
        }
        if !restored {
            expected.extend(
                prepared
                    .graph
                    .new_documents
                    .iter()
                    .map(|document| &document.path),
            );
        }
        ensure!(
            identities.len() == receipts.len()
                && identities.keys().copied().eq(expected.into_iter()),
            "Section graph publication identities do not match its files"
        );
    }
    let root_receipts: Vec<_> = identities
        .get(&root.path)
        .map(|identity| PublishedProfileSource {
            path: root.path.clone(),
            identity: *identity,
        })
        .into_iter()
        .collect();
    let root_phase = match phase {
        ProfileSourceEditPhase::Original => ProfileSourceEditPhase::Original,
        ProfileSourceEditPhase::Published(_) => ProfileSourceEditPhase::Published(&root_receipts),
        ProfileSourceEditPhase::Restored(_) => ProfileSourceEditPhase::Restored(&root_receipts),
    };
    crate::profile_source_edit::verify_profile_source_edit(
        std::slice::from_ref(root),
        std::slice::from_ref(&prepared.root_fingerprint),
        &[ProfileSourceTarget {
            path: root.path.clone(),
            target: root.path.clone(),
        }],
        root_phase,
    )?;
    for document in &prepared.graph.new_documents {
        ensure!(
            document.path.parent() == Some(folder) && folder.canonicalize()?.as_path() == folder,
            "Section graph copy folder changed"
        );
        if receipts.is_none() || restored {
            ensure!(
                std::fs::symlink_metadata(&document.path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Section graph copy must not exist in this phase"
            );
        } else {
            ensure!(
                std::fs::symlink_metadata(&document.path)?.is_file(),
                "Section graph copy must be a regular file"
            );
            let actual = crate::file::management::fingerprint(
                &document.path,
                Some(document.source.as_bytes()),
            )?;
            ensure!(
                actual.identity == Some(identities[&document.path]),
                "Section graph copy identity changed"
            );
        }
    }
    Ok(())
}

/// Verify the actual published graph before a cache handoff, without activation.
pub async fn verify_section_graph_publication(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, false, false).await
}

/// Accept only a byte-equivalent cache successor. This checks loaded sources,
/// not the active runtime revision or network behavior.
pub async fn verify_section_graph_cache_handoff(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, false, true).await
}

/// Verify restored source contents and remaining dependencies without deleting
/// files or performing the restore itself.
pub async fn verify_section_graph_restoration(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[crate::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, true, true).await
}

async fn verify_section_graph_state(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[crate::profile_source_edit::PublishedProfileSource],
    restored: bool,
    after_cache_handoff: bool,
) -> Result<serde_json::Value> {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    let phase = || {
        if restored {
            ProfileSourceEditPhase::Restored(identities)
        } else {
            ProfileSourceEditPhase::Published(identities)
        }
    };
    verify_section_graph_files(prepared, phase())?;
    let lease = CacheRead::open(&prepared.cache_dir).await?;
    ensure!(
        after_cache_handoff || lease.root == prepared.cache_generation,
        "Section graph cache generation changed before handoff"
    );
    let paths: BTreeSet<_> = prepared.preview.dependencies.keys().cloned().collect();
    ensure!(
        prepared.preview.dependencies == dependency_fingerprints(&paths)?,
        "Section graph original dependencies changed"
    );
    verify_cache_dependency_successor(
        &prepared.preview.dependencies,
        &prepared.cache_generation,
        &lease.root,
    )?;
    for document in &prepared.sources {
        if document.path != prepared.graph.root.path {
            let path = dependency_path(&document.path, &prepared.cache_generation);
            ensure!(
                prepared.preview.dependencies.contains_key(&path)
                    && spike_profile_files::read::read_file(&path)? == document.original.as_bytes(),
                "Section graph original source changed"
            );
        }
    }
    let current = preview::load_cached_sources(
        &prepared.requested_path,
        &prepared.cache_dir,
        prepared.installed_dir.as_deref(),
        None,
    )
    .await?;
    ensure!(
        current.lease.root == lease.root,
        "Section graph cache changed during verification"
    );
    let (digest, conditions) = if restored {
        (
            &prepared.preview.original_digest,
            &prepared.preview.original_conditions,
        )
    } else {
        (
            &prepared.preview.candidate_digest,
            &prepared.preview.candidate_conditions,
        )
    };
    ensure!(
        profile_digest(&current.loaded.profile)? == *digest
            && include_conditions_digest(&current.loaded.profile)? == *conditions,
        "Section graph loaded configuration does not match its phase"
    );
    let mut options =
        preview::resource_expand_options(&current, prepared.installed_dir.as_deref(), &[]).await?;
    options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    ensure!(
        rule_digest(
            &current.loaded.profile,
            &prepared.graph.root.path,
            &mut options,
            &mut resources
        )? == prepared.preview.expanded_rule_digest,
        "Section graph loaded rule resources changed"
    );
    for path in resources {
        let path = dependency_path(&path, &lease.root);
        let original = path.strip_prefix(&lease.root).map_or_else(
            |_| path.clone(),
            |relative| prepared.cache_generation.join(relative),
        );
        ensure!(
            prepared.preview.dependencies.contains_key(&original),
            "Section graph acquired an unbound resource"
        );
    }
    verify_section_graph_files(prepared, phase())?;
    ensure!(
        prepared.preview.dependencies == dependency_fingerprints(&paths)?,
        "Section graph original dependencies changed"
    );
    verify_cache_dependency_successor(
        &prepared.preview.dependencies,
        &prepared.cache_generation,
        &lease.root,
    )?;
    ensure!(
        CacheRead::open(&prepared.cache_dir).await?.root == lease.root,
        "Section graph cache changed during verification"
    );
    Ok(serde_json::json!({"valid": true, "binding": current.binding}))
}

async fn load_section_graph_sources(
    prepared: &CachedProfileSectionGraphPreparation,
) -> Result<preview::CachedSources> {
    let cached = preview::load_cached_sources(
        &prepared.requested_path,
        &prepared.cache_dir,
        prepared.installed_dir.as_deref(),
        Some(&prepared.binding),
    )
    .await?;
    ensure!(
        cached.lease.root == prepared.cache_generation,
        "Section graph cache generation changed"
    );
    let (_, current) = include_source_documents(&cached)?;
    ensure!(
        current.len() == prepared.sources.len()
            && current
                .iter()
                .zip(&prepared.sources)
                .all(|(current, original)| current.path == original.path
                    && current.original == original.original),
        "Section graph source documents changed"
    );
    Ok(cached)
}

async fn check_section_graph_candidate(
    cached: &preview::CachedSources,
    sources: &[PolicyFileEdit],
    graph: &profile::LinkedSectionGraphPlan,
    installed_dir: Option<&Path>,
) -> Result<SectionGraphPreview> {
    check_section_graph_candidate_at(cached, sources, graph, installed_dir, &graph.root.path).await
}

async fn check_section_graph_candidate_at(
    cached: &preview::CachedSources,
    sources: &[PolicyFileEdit],
    graph: &profile::LinkedSectionGraphPlan,
    installed_dir: Option<&Path>,
    root: &Path,
) -> Result<SectionGraphPreview> {
    let origin_root = &graph.root.path;
    let mut local = HashMap::new();
    let mut remote = HashMap::new();
    for document in sources {
        if remote_cache::looks_like_url(&document.path.to_string_lossy()) {
            remote.insert(
                document.path.to_string_lossy().into_owned(),
                profile::RemoteIncludeDocument {
                    source: remote_cache::display_remote_resource(&document.path.to_string_lossy())
                        .into(),
                    text: document.original.clone(),
                },
            );
        } else {
            let source = if document.path == root && root == origin_root {
                &graph.root.source
            } else {
                &document.original
            };
            let previous = local.insert(document.path.canonicalize()?, source.clone());
            ensure!(
                previous.is_none_or(|previous| previous == *source),
                "Section graph source aliases changed"
            );
        }
    }
    if root != origin_root {
        ensure!(
            local
                .insert(root.into(), graph.root.source.clone())
                .is_none(),
            "Section graph copy root conflicts with an original source"
        );
    }
    for document in &graph.new_documents {
        ensure!(
            local
                .insert(document.path.clone(), document.source.clone())
                .is_none(),
            "Section graph candidate paths conflict"
        );
    }
    let parsed = profile::parse_planned_profile(root, &ParseOptions::default(), local, remote)
        .map_err(|_| anyhow!("Section graph candidate is invalid"))?;
    let original = parse_snapshot(origin_root, sources, &graph.root.original, false)?;
    ensure!(
        include_conditions_digest(&parsed)? == include_conditions_digest(&original)?,
        "Section graph include conditions changed"
    );
    let candidate = remote_include::apply_loaded_modules(
        parsed,
        root,
        &ParseOptions::default(),
        installed_dir,
        None,
    )
    .map_err(|_| anyhow!("Section graph module namespace is unavailable"))?;
    let mut diagnostic_candidate = candidate.clone();
    restore_section_graph_diagnostic_origins(&mut diagnostic_candidate, sources, graph)?;
    if root != origin_root {
        for block in &mut diagnostic_candidate.sections {
            if block.file.as_deref() == Some(root) {
                block.file = Some(origin_root.clone());
            }
            for entry in &mut block.entries {
                let file = match entry {
                    profile::Entry::Named { file, .. }
                    | profile::Entry::List { file, .. }
                    | profile::Entry::KeyValue { file, .. }
                    | profile::Entry::Include { file, .. }
                    | profile::Entry::Comment { file, .. } => file,
                };
                if file.as_deref() == Some(root) {
                    *file = Some(origin_root.clone());
                }
            }
        }
    }
    check_document_errors(&cached.loaded.profile, &diagnostic_candidate)?;
    let mut options = preview::resource_expand_options(cached, installed_dir, &[]).await?;
    options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    let rules = rule_digest(
        &cached.loaded.profile,
        origin_root,
        &mut options,
        &mut resources,
    )?;
    options.local_texts_only = true;
    ensure!(
        rules == rule_digest(&candidate, root, &mut options, &mut resources)?,
        "Section graph would change expanded rule resources"
    );
    let mut paths: BTreeSet<_> = preview::input_fingerprints(
        &cached.loaded.profile,
        origin_root,
        &cached.lease.root,
        installed_dir,
    )?
    .into_keys()
    .map(|path| dependency_path(&path, &cached.lease.root))
    .collect();
    paths.extend(resources);
    if let Some(directory) = installed_dir {
        paths.insert(directory.join("index.json"));
    }
    paths.remove(origin_root);
    Ok(SectionGraphPreview {
        original_digest: profile_digest(&cached.loaded.profile)?,
        original_conditions: include_conditions_digest(&cached.loaded.profile)?,
        candidate_digest: profile_digest(&candidate)?,
        candidate_conditions: include_conditions_digest(&candidate)?,
        expanded_rule_digest: rules,
        dependencies: dependency_fingerprints(&paths)?,
    })
}

impl CachedProfileMaterializationPlan {
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Private preparation for a managed editing layer and its initial upstream
/// snapshot. Neither text grants permission to publish files or cache state.
pub struct CachedManagedLinkedCopyPlan {
    requested_path: PathBuf,
    cache_dir: PathBuf,
    installed_dir: Option<PathBuf>,
    selected: Vec<LinkedProfileSection>,
    editable: Vec<LinkedProfileSection>,
    binding: String,
    cache_generation: PathBuf,
    root_fingerprint: crate::file::management::ProfileFileFingerprint,
    dependencies: BTreeMap<PathBuf, Option<String>>,
    source: String,
    upstream_seed: String,
    expanded_rule_digest: String,
}

impl CachedManagedLinkedCopyPlan {
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn upstream_seed(&self) -> &str {
        &self.upstream_seed
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedManagedLinkedCopyRequest {
    pub path: PathBuf,
    pub cache_dir: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub sections: Vec<LinkedProfileSection>,
    pub editable_sections: Vec<LinkedProfileSection>,
    pub expected_binding: String,
}

impl CachedManagedLinkedCopyRequest {
    async fn plan(&self) -> Result<CachedManagedLinkedCopyPlan> {
        Box::pin(plan_cached_managed_linked_copy(
            &self.path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            &self.sections,
            &self.editable_sections,
            &self.expected_binding,
        ))
        .await
    }
}

/// Return a bound candidate only; no native file or cache is created here.
pub async fn prepare_cached_managed_linked_copy(
    request: &CachedManagedLinkedCopyRequest,
) -> Result<serde_json::Value> {
    let plan = request.plan().await?;
    Ok(serde_json::json!({"source": plan.source(), "binding": request.expected_binding}))
}

/// Initialize cache for an exact native-owned candidate, returning both bindings.
pub async fn initialize_bound_managed_linked_document(
    request: &CachedManagedLinkedCopyRequest,
    candidate: &Path,
    identity: [u64; 2],
) -> Result<serde_json::Value> {
    let plan = request.plan().await?;
    let prepared = Box::pin(prepare_cached_managed_linked_cache(
        &plan, candidate, identity,
    ))
    .await?;
    let receipt = Box::pin(prepared.commit()).await?;
    Ok(
        serde_json::json!({"valid": true, "original_binding": receipt.original_binding(),
        "candidate_binding": receipt.candidate_binding(), "cache_changed": receipt.cache_changed()}),
    )
}

/// Plan a same-folder local editing layer without fetching or publishing.
pub async fn plan_cached_managed_linked_copy(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    selected: &[LinkedProfileSection],
    editable: &[LinkedProfileSection],
    expected_binding: &str,
) -> Result<CachedManagedLinkedCopyPlan> {
    ensure!(
        path.is_absolute() && selected.len() <= 128 && editable.len() <= 128,
        "Managed copy requires bounded sections and an absolute path"
    );
    let checked =
        preview::validate_cached_document(path, cache_dir, installed_dir, Some(expected_binding))
            .await?;
    ensure!(
        checked["valid"] == true,
        "Original configuration is invalid"
    );
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, Some(expected_binding))
            .await?;
    let root = &cached.root;
    ensure!(
        std::fs::symlink_metadata(path)?.is_file(),
        "Managed copy requires a regular original configuration"
    );
    for protected in [
        Some(cache_dir),
        Some(cached.lease.root.as_path()),
        installed_dir,
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(protected) = protected.canonicalize() {
            ensure!(
                !root.starts_with(protected),
                "Cached and installed sources cannot be converted directly"
            );
        }
    }
    let (original, documents) = include_source_documents(&cached)?;
    let original_source = &documents
        .iter()
        .find(|document| document.path == *root)
        .ok_or_else(|| anyhow!("Original configuration source is missing"))?
        .original;
    let physical = profile::parse_str(
        original_source,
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
    let root_fingerprint =
        crate::file::management::fingerprint(root, Some(original_source.as_bytes()))?;
    let sections: BTreeSet<_> = physical
        .sections
        .iter()
        .filter(|section| {
            section
                .entries
                .iter()
                .any(|entry| matches!(entry, profile::Entry::Include { .. }))
        })
        .map(|section| LinkedProfileSection {
            name: section.name.clone(),
            arg: section.arg.clone(),
        })
        .collect();
    ensure!(sections.len() <= 128, "Too many detached sections");
    let mut local = profile::local_profile_copy(original_source).map_err(anyhow::Error::msg)?;
    for section in sections {
        local = build_source(&original, &documents, &section, root, &local)?;
    }
    let candidate = candidate_profile(root, &documents, &local, installed_dir)?;
    check_document_errors(&cached.loaded.profile, &candidate)?;
    let mut options = preview::resource_expand_options(&cached, installed_dir, &[]).await?;
    options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    let expanded_rule_digest =
        rule_digest(&cached.loaded.profile, root, &mut options, &mut resources)?;
    options.local_texts_only = true;
    ensure!(
        expanded_rule_digest == rule_digest(&candidate, root, &mut options, &mut resources)?,
        "Managed materialization would change expanded rule resources"
    );
    // Only this internal template carries managed metadata; the editing layer
    // and seed both contain the bound materialized content without that header.
    let template = format!("#!MANAGED-CONFIG {}\n{local}", managed.url);
    let source = profile::linked_managed_profile_edit_copy(&template, selected, editable)
        .map_err(anyhow::Error::msg)?;
    let upstream = profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow!("Managed upstream cannot be represented"))?;
    let mut linked_documents = documents.clone();
    linked_documents.retain(|document| document.path != Path::new(&upstream));
    linked_documents.push(PolicyFileEdit {
        path: upstream.into(),
        original: local.clone(),
        source: local.clone(),
    });
    let linked = candidate_profile(root, &linked_documents, &source, installed_dir)?;
    check_document_errors(&cached.loaded.profile, &linked)?;
    ensure!(
        expanded_rule_digest == rule_digest(&linked, root, &mut options, &mut resources)?,
        "Managed seed would change linked rule resources"
    );
    let mut paths: BTreeSet<_> = preview::input_fingerprints(
        &cached.loaded.profile,
        root,
        &cached.lease.root,
        installed_dir,
    )?
    .into_keys()
    .map(|path| dependency_path(&path, &cached.lease.root))
    .collect();
    paths.extend(resources);
    if let Some(directory) = installed_dir {
        paths.insert(directory.join("index.json"));
    }
    let dependencies = dependency_fingerprints(&paths)?;
    preview::load_cached_sources(path, cache_dir, installed_dir, Some(expected_binding)).await?;
    ensure!(
        crate::file::management::fingerprint(root, Some(original_source.as_bytes()))?
            == root_fingerprint
            && dependencies == dependency_fingerprints(&paths)?,
        "Managed copy sources changed during preparation"
    );
    Ok(CachedManagedLinkedCopyPlan {
        requested_path: path.into(),
        cache_dir: cache_dir.into(),
        installed_dir: installed_dir.map(Path::to_path_buf),
        selected: selected.into(),
        editable: editable.into(),
        binding: expected_binding.into(),
        cache_generation: cached.lease.root.clone(),
        root_fingerprint,
        dependencies,
        source,
        upstream_seed: local,
        expanded_rule_digest,
    })
}

/// Re-plan from the same original namespace; this is not a publication receipt.
pub async fn verify_cached_managed_linked_copy(plan: &CachedManagedLinkedCopyPlan) -> Result<()> {
    let current = plan_cached_managed_linked_copy(
        &plan.requested_path,
        &plan.cache_dir,
        plan.installed_dir.as_deref(),
        &plan.selected,
        &plan.editable,
        &plan.binding,
    )
    .await?;
    ensure!(
        current.root_fingerprint == plan.root_fingerprint
            && current.cache_generation == plan.cache_generation
            && current.dependencies == plan.dependencies
            && current.source == plan.source
            && current.upstream_seed == plan.upstream_seed
            && current.expanded_rule_digest == plan.expanded_rule_digest,
        "Managed copy sources changed; reopen the conversion"
    );
    Ok(())
}

/// Prepare a same-folder linked copy from a bound original, without creating it.
pub async fn prepare_cached_linked_copy(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    sections: &[LinkedProfileSection],
    expected_binding: &str,
) -> Result<serde_json::Value> {
    ensure!(sections.len() <= 128, "Too many synchronized sections");
    let checked =
        preview::validate_cached_document(path, cache_dir, installed_dir, Some(expected_binding))
            .await?;
    ensure!(
        checked["valid"] == true,
        "Original configuration is invalid"
    );
    let root = path.canonicalize()?;
    let reference = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("Original filename cannot be represented"))?;
    let original = String::from_utf8(spike_profile_files::read::read_file(&root)?)?;
    let physical = profile::parse_str(
        &original,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Original configuration is invalid"))?;
    let detached = physical
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .any(|entry| matches!(entry, profile::Entry::Include { .. }));
    let managed_materialized = if detached
        && profile::ManagedConfig::from_profile(&physical)
            .ok()
            .flatten()
            .is_some()
    {
        // First make every section independent, then apply the direct-copy
        // selection against the original filename rather than its upstream URL.
        let editable = profile::linked_profile_sections(&original).map_err(anyhow::Error::msg)?;
        Some(
            Box::pin(plan_cached_managed_linked_copy(
                path,
                cache_dir,
                installed_dir,
                &[],
                &editable,
                expected_binding,
            ))
            .await?,
        )
    } else {
        None
    };
    let materialized = if detached && managed_materialized.is_none() {
        plan_cached_profile_materialization_except(
            path,
            cache_dir,
            installed_dir,
            Some(expected_binding),
            sections,
        )
        .await?
    } else {
        None
    };
    let independent = if let Some(plan) = &managed_materialized {
        plan.source()
    } else {
        materialized
            .as_ref()
            .map_or(original.as_str(), |plan| plan.source())
    };
    let source = profile::linked_profile_copy(independent, reference, sections)
        .map_err(anyhow::Error::msg)?;
    if let Some(plan) = &managed_materialized {
        Box::pin(verify_cached_managed_linked_copy(plan)).await?;
    }
    if let Some(plan) = &materialized {
        verify_cached_profile_materialization(plan).await?;
    }
    ensure!(
        spike_profile_files::read::read_file(&root)? == original.as_bytes(),
        "Original configuration changed during copy preparation"
    );
    preview::validate_cached_document(path, cache_dir, installed_dir, Some(expected_binding))
        .await?;
    Ok(serde_json::json!({"source": source, "binding": expected_binding}))
}

/// Materialize every detached section of a local original in one candidate.
/// Modules remain external; no source, cache or runtime is published here.
pub async fn plan_cached_profile_materialization(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
) -> Result<CachedProfileMaterializationPlan> {
    plan_cached_profile_materialization_except(
        path,
        cache_dir,
        installed_dir,
        expected_binding,
        &[],
    )
    .await?
    .ok_or_else(|| anyhow!("Materialization requires bounded detached sections"))
}

async fn plan_cached_profile_materialization_except(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    synchronized: &[LinkedProfileSection],
) -> Result<Option<CachedProfileMaterializationPlan>> {
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    let source = String::from_utf8(spike_profile_files::read::read_file(&cached.root)?)?;
    let physical = profile::parse_str(
        &source,
        &ParseOptions {
            expand_includes: false,
            keep_comments: true,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Original configuration is invalid"))?;
    let sections: BTreeSet<_> = physical
        .sections
        .iter()
        .filter(|section| {
            section
                .entries
                .iter()
                .any(|entry| matches!(entry, profile::Entry::Include { .. }))
        })
        .map(|section| LinkedProfileSection {
            name: section.name.clone(),
            arg: section.arg.clone(),
        })
        .filter(|section| !synchronized.contains(section))
        .collect();
    if sections.is_empty() {
        return Ok(None);
    }
    ensure!(
        sections.len() <= 128,
        "Materialization requires bounded detached sections"
    );
    let mut plans = Vec::new();
    let mut bytes = 0usize;
    for section in sections {
        let plan = plan_cached_profile_unlink(
            path,
            cache_dir,
            installed_dir,
            &section,
            Some(&cached.binding),
        )
        .await?;
        bytes = bytes
            .saturating_add(plan.document.source.len())
            .saturating_add(
                plan.source_documents
                    .iter()
                    .map(|document| document.original.len())
                    .sum::<usize>(),
            );
        ensure!(
            bytes <= 64 * 1024 * 1024,
            "Materialization plans exceed the aggregate size limit"
        );
        ensure!(
            plan.document.original == source,
            "Original configuration changed during materialization"
        );
        plans.push(plan);
    }
    let first = &plans[0];
    let original = original_profile(first)?;
    let mut candidate_source = source;
    for plan in &plans {
        ensure!(
            plan.root_fingerprint == first.root_fingerprint
                && plan.namespace_binding == first.namespace_binding
                && plan.cache_generation == first.cache_generation,
            "Materialization sources changed during preparation"
        );
        candidate_source = build_source(
            &original,
            &first.source_documents,
            &plan.section,
            &first.document.path,
            &candidate_source,
        )?;
    }
    let plan = CachedProfileMaterializationPlan {
        plans,
        source: candidate_source,
    };
    verify_cached_profile_materialization(&plan).await?;
    Ok(Some(plan))
}

/// Recheck all original inputs and the joint candidate, without publication.
pub async fn verify_cached_profile_materialization(
    plan: &CachedProfileMaterializationPlan,
) -> Result<()> {
    let first = plan
        .plans
        .first()
        .ok_or_else(|| anyhow!("Materialization plan is empty"))?;
    let original = original_profile(first)?;
    let mut source = first.document.original.clone();
    for section in &plan.plans {
        verify_cached_profile_unlink(section, None).await?;
        source = build_source(
            &original,
            &first.source_documents,
            &section.section,
            &first.document.path,
            &source,
        )?;
    }
    ensure!(source == plan.source, "Materialization candidate changed");
    let candidate = candidate_profile(
        &first.document.path,
        &first.source_documents,
        &source,
        first.installed_dir.as_deref(),
    )?;
    let cached = preview::load_cached_sources(
        &first.requested_path,
        &first.cache_dir,
        first.installed_dir.as_deref(),
        Some(&first.namespace_binding),
    )
    .await?;
    check_document_errors(&cached.loaded.profile, &candidate)?;
    let mut options =
        preview::resource_expand_options(&cached, first.installed_dir.as_deref(), &[]).await?;
    options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    let original_rules = rule_digest(
        &cached.loaded.profile,
        &first.document.path,
        &mut options,
        &mut resources,
    )?;
    options.local_texts_only = true;
    ensure!(
        original_rules
            == rule_digest(
                &candidate,
                &first.document.path,
                &mut options,
                &mut resources
            )?,
        "Materialization would change expanded rule resources"
    );
    for section in &plan.plans {
        verify_cached_profile_unlink(section, None).await?;
    }
    Ok(())
}

/// Prepare a single local-root replacement. Does not fetch, publish or reload.
pub async fn plan_cached_profile_unlink(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    section: &LinkedProfileSection,
    expected_binding: Option<&str>,
) -> Result<CachedProfileUnlinkPlan> {
    preview::validate_editor_section(&section.name, section.arg.as_deref())?;
    ensure!(
        path.is_absolute(),
        "Unlinking requires an absolute configuration path"
    );
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    let root = &cached.root;
    validate_unlink_root(root, cache_dir, &cached.lease.root, installed_dir)?;
    let (original, source_documents) = include_source_documents(&cached)?;
    let original_source = &source_documents
        .iter()
        .find(|document| document.path == *root)
        .ok_or_else(|| anyhow!("Original configuration source is missing"))?
        .original;
    let source = build_source(&original, &source_documents, section, root, original_source)?;
    let candidate = candidate_profile(root, &source_documents, &source, installed_dir)?;
    check_document_errors(&cached.loaded.profile, &candidate)?;
    let mut resource_options =
        preview::resource_expand_options(&cached, installed_dir, &[]).await?;
    resource_options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    let original_rules = rule_digest(
        &cached.loaded.profile,
        root,
        &mut resource_options,
        &mut resources,
    )?;
    resource_options.local_texts_only = true;
    ensure!(
        original_rules == rule_digest(&candidate, root, &mut resource_options, &mut resources)?,
        "Unlinking would change expanded rule resources"
    );
    let mut paths: BTreeSet<_> = preview::input_fingerprints(
        &cached.loaded.profile,
        root,
        &cached.lease.root,
        installed_dir,
    )?
    .into_keys()
    .map(|path| dependency_path(&path, &cached.lease.root))
    .collect();
    paths.extend(resources);
    if let Some(dir) = installed_dir {
        paths.insert(dir.join("index.json"));
    }
    paths.remove(root);
    let plan = CachedProfileUnlinkPlan {
        requested_path: path.into(),
        cache_dir: cache_dir.into(),
        installed_dir: installed_dir.map(Path::to_path_buf),
        section: section.clone(),
        document: PolicyFileEdit {
            path: root.clone(),
            original: original_source.clone(),
            source,
        },
        root_fingerprint: crate::file::management::fingerprint(
            root,
            Some(original_source.as_bytes()),
        )?,
        namespace_binding: cached.binding.clone(),
        cache_generation: cached.lease.root.clone(),
        source_documents,
        dependencies: dependency_fingerprints(&paths)?,
        candidate_digest: profile_digest(&candidate)?,
        expanded_rule_digest: original_rules,
    };
    verify_source_documents(&plan)?;
    preview::load_cached_sources(path, cache_dir, installed_dir, Some(&cached.binding)).await?;
    ensure!(
        plan.dependencies == dependency_fingerprints(&paths)?,
        "Unlink dependencies changed during preparation"
    );
    Ok(plan)
}

fn include_source_documents(
    cached: &preview::CachedSources,
) -> Result<(Profile, Vec<PolicyFileEdit>)> {
    let root = &cached.root;
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let remote = cached
        .loaded
        .remote_documents
        .iter()
        .map(|(url, document)| {
            (
                url.clone(),
                profile::RemoteIncludeDocument {
                    source: url.into(),
                    text: document.text.to_string(),
                },
            )
        })
        .collect();
    // Parse the include graph before modules; module overlays remain external.
    let original = profile::parse_file_with_remote_includes(root, &options, remote)
        .map_err(|_| anyhow!("Original include sources are unavailable"))?;
    let mut origins = BTreeSet::from([root.clone()]);
    origins.extend(original.expanded_includes.iter().cloned());
    for block in &original.sections {
        origins.extend(block.file.iter().cloned());
        origins.extend(
            block
                .entries
                .iter()
                .filter_map(profile::Entry::file)
                .cloned(),
        );
    }
    ensure!(
        origins.len() <= 128,
        "Unlink sources exceed the document limit"
    );
    let mut source_documents = Vec::new();
    let mut total = 0usize;
    for path in origins {
        let text = if let Some(document) = cached
            .loaded
            .remote_documents
            .get(&path.to_string_lossy().to_string())
        {
            document.text.to_string()
        } else {
            String::from_utf8(spike_profile_files::read::read_file(&path)?)?
        };
        total = total.saturating_add(text.len());
        ensure!(
            total <= 32 * 1024 * 1024,
            "Unlink sources exceed the size limit"
        );
        source_documents.push(PolicyFileEdit {
            path,
            source: text.clone(),
            original: text,
        });
    }
    Ok((original, source_documents))
}

/// Verify before publication, or after publication using its captured dev/inode.
/// The native publisher owns the atomic replacement and guarded rollback.
pub async fn verify_cached_profile_unlink(
    plan: &CachedProfileUnlinkPlan,
    published_identity: Option<[u64; 2]>,
) -> Result<serde_json::Value> {
    verify_unlink(plan, published_identity, false).await
}

/// Check the published source after a runtime reload. The old dependency files
/// remain guarded, while the current loaded graph must match the candidate.
pub async fn verify_cached_profile_unlink_publication(
    plan: &CachedProfileUnlinkPlan,
    published_identity: [u64; 2],
) -> Result<serde_json::Value> {
    verify_unlink(plan, Some(published_identity), true).await
}

async fn verify_unlink(
    plan: &CachedProfileUnlinkPlan,
    published_identity: Option<[u64; 2]>,
    after_runtime_reload: bool,
) -> Result<serde_json::Value> {
    ensure!(
        plan.dependencies.len() <= 1024
            && plan.source_documents.len() <= 128
            && plan
                .document
                .original
                .len()
                .saturating_add(plan.document.source.len())
                <= 16 * 1024 * 1024,
        "Unlink publication plan exceeds the size limit"
    );
    preview::validate_editor_section(&plan.section.name, plan.section.arg.as_deref())?;
    ensure!(
        plan.requested_path.canonicalize()? == plan.document.path,
        "Configuration location changed during unlinking"
    );
    let lease = CacheRead::open(&plan.cache_dir).await?;
    ensure!(
        after_runtime_reload || lease.root == plan.cache_generation,
        "Cached sources changed during unlinking"
    );
    verify_root(plan, published_identity)?;
    let paths: BTreeSet<_> = plan.dependencies.keys().cloned().collect();
    ensure!(
        plan.dependencies == dependency_fingerprints(&paths)?,
        "Unlink dependencies changed during publication"
    );
    verify_cache_successor(plan, &lease.root)?;
    verify_source_documents(plan)?;
    let original = original_profile(plan)?;
    ensure!(
        build_source(
            &original,
            &plan.source_documents,
            &plan.section,
            &plan.document.path,
            &plan.document.original
        )? == plan.document.source,
        "Unlink source plan changed during publication"
    );
    let candidate = candidate_profile(
        &plan.document.path,
        &plan.source_documents,
        &plan.document.source,
        plan.installed_dir.as_deref(),
    )?;
    ensure!(
        profile_digest(&candidate)? == plan.candidate_digest,
        "Candidate configuration changed during unlinking"
    );
    let current = preview::load_cached_sources(
        &plan.requested_path,
        &plan.cache_dir,
        plan.installed_dir.as_deref(),
        published_identity
            .is_none()
            .then_some(plan.namespace_binding.as_str()),
    )
    .await?;
    if published_identity.is_some() {
        ensure!(
            profile_digest(&current.loaded.profile)? == plan.candidate_digest,
            "Published configuration does not match the unlink plan"
        );
    }
    let mut options =
        preview::resource_expand_options(&current, plan.installed_dir.as_deref(), &[]).await?;
    options.retain_local_texts = true;
    let mut resources = BTreeSet::new();
    ensure!(
        rule_digest(
            &candidate,
            &plan.document.path,
            &mut options,
            &mut resources
        )? == plan.expanded_rule_digest
            && resources
                .iter()
                .all(|path| plan.dependencies.contains_key(path)),
        "Expanded rule resources changed during unlinking"
    );
    verify_root(plan, published_identity)?;
    ensure!(
        plan.dependencies == dependency_fingerprints(&paths)?,
        "Unlink dependencies changed during publication"
    );
    verify_cache_successor(plan, &lease.root)?;
    ensure!(
        CacheRead::open(&plan.cache_dir).await?.root == lease.root,
        "Cached sources changed during unlinking"
    );
    Ok(serde_json::json!({"valid": true, "binding": current.binding}))
}

fn verify_cache_successor(plan: &CachedProfileUnlinkPlan, current: &Path) -> Result<()> {
    verify_cache_dependency_successor(&plan.dependencies, &plan.cache_generation, current)
}

fn verify_root(plan: &CachedProfileUnlinkPlan, published: Option<[u64; 2]>) -> Result<()> {
    ensure!(
        plan.root_fingerprint.path == plan.document.path
            && plan.root_fingerprint.sha256
                == hex::encode(Sha256::digest(plan.document.original.as_bytes()))
            && std::fs::symlink_metadata(&plan.document.path)?.is_file(),
        "Unlink root precondition is invalid"
    );
    let mut expected = plan.root_fingerprint.clone();
    if let Some(identity) = published {
        expected.identity = Some(identity);
        expected.sha256 = hex::encode(Sha256::digest(plan.document.source.as_bytes()));
    }
    ensure!(
        crate::file::management::fingerprint(&plan.document.path, None)? == expected,
        "Configuration identity or contents changed during unlinking"
    );
    Ok(())
}

fn verify_source_documents(plan: &CachedProfileUnlinkPlan) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut size = 0usize;
    for document in &plan.source_documents {
        size = size.saturating_add(document.original.len());
        ensure!(
            seen.insert(&document.path)
                && size <= 32 * 1024 * 1024
                && document.source == document.original,
            "Original unlink source snapshot is invalid"
        );
        if document.path == plan.document.path {
            ensure!(
                document.original == plan.document.original,
                "Original unlink root snapshot is invalid"
            );
        } else {
            let path = dependency_path(&document.path, &plan.cache_generation);
            ensure!(
                plan.dependencies.contains_key(&path)
                    && spike_profile_files::read::read_file(&path)? == document.original.as_bytes(),
                "Original unlink source changed during publication"
            );
        }
    }
    ensure!(
        seen.contains(&plan.document.path),
        "Original unlink root snapshot is missing"
    );
    Ok(())
}

fn original_profile(plan: &CachedProfileUnlinkPlan) -> Result<Profile> {
    parse_snapshot(
        &plan.document.path,
        &plan.source_documents,
        &plan.document.original,
        true,
    )
}

#[cfg(test)]
mod tests;
