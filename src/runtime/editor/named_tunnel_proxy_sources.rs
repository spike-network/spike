//! Bind local node/tunnel drafts to physical sources and file identities.
//! Cached and running namespaces require a separate complete-source binding.

use super::named_tunnel_proxy_editor::{
    NamedTunnelProxyDraft, NamedTunnelSourceDraft, ProxyDraftMutation,
};
use super::profile_file_management::{ProfileFileFingerprint, fingerprint};
use super::profile_source_edit::{
    ProfileSourceEditPhase, recheck_targets, verify_profile_source_edit,
};
pub use super::profile_source_edit::{
    ProfileSourceTarget as NamedTunnelSourceTarget,
    PublishedProfileSource as PublishedNamedTunnelSource,
};
use crate::profile::{self, PolicyFileEdit, ProxyDefinition};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub struct NamedTunnelPhysicalSource {
    pub path: PathBuf,
    pub display_path: PathBuf,
    pub read_only: bool,
    pub local_declarations: usize,
}

#[derive(Serialize, Deserialize)]
pub struct NamedTunnelSharedNode {
    pub path: PathBuf,
    pub line: usize,
    pub name: String,
    pub requirement: Option<String>,
}

#[derive(Serialize)]
pub struct NamedTunnelProxySources {
    pub profile_path: PathBuf,
    pub proxy_path: PathBuf,
    pub section: String,
    pub name: String,
    pub proxy_read_only: bool,
    pub tunnel_sources: Vec<NamedTunnelPhysicalSource>,
    pub documents: Vec<PolicyFileEdit>,
    pub fingerprints: Vec<ProfileFileFingerprint>,
    pub source_targets: Vec<NamedTunnelSourceTarget>,
    pub shared_nodes: Vec<NamedTunnelSharedNode>,
    pub references_complete: bool,
    pub binding: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundNamedTunnelProxyDraft {
    pub profile_path: PathBuf,
    pub proxy_path: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub expected_binding: String,
    pub mutation: ProxyDraftMutation,
    pub tunnel_sources: Vec<NamedTunnelSourceDraft>,
    #[serde(default)]
    pub acknowledge_shared_references: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundNamedTunnelProxyEditPlan {
    pub documents: Vec<PolicyFileEdit>,
    pub fingerprints: Vec<ProfileFileFingerprint>,
    pub source_targets: Vec<NamedTunnelSourceTarget>,
    pub section: String,
    pub name: String,
    pub binding: String,
}

/// Reads only physical configuration text and metadata. It neither downloads
/// sources nor starts a tunnel, login flow or runtime.
pub fn read_named_tunnel_proxy_sources(
    profile_path: &Path,
    proxy_path: &Path,
    definition: &ProxyDefinition,
    installed_dir: Option<&Path>,
) -> Result<NamedTunnelProxySources> {
    ensure!(
        profile_path.is_absolute() && proxy_path.is_absolute(),
        "Configuration paths must be absolute"
    );
    let section = match definition.protocol.to_ascii_lowercase().as_str() {
        "wireguard" => "WireGuard",
        "tailscale" => "Tailscale",
        _ => return Err(anyhow!("Node does not reference a named tunnel")),
    };
    let name = profile::proxy_editor_presentation(definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    let proxy = profile::profile_section_source_catalog(profile_path, "Proxy", None)
        .map_err(|_| anyhow!("Node sources are unavailable; reopen the editor"))?;
    let tunnel = profile::profile_section_source_catalog(profile_path, section, Some(&name))
        .map_err(|_| anyhow!("Named tunnel sources are unavailable; reopen the editor"))?;
    let catalogs = (
        serde_json::to_value(&proxy)?,
        serde_json::to_value(&tunnel)?,
    );
    let canonical_proxy = proxy_path
        .canonicalize()
        .map_err(|_| anyhow!("Node source is unavailable"))?;
    let selected = proxy
        .sources
        .iter()
        .find(|source| source.path == canonical_proxy)
        .ok_or_else(|| anyhow!("Selected file is not a node source for this configuration"))?;
    let namespace =
        super::profile_section_preview::file_editor_namespace_info(profile_path, installed_dir)?;
    let mut references_complete = !proxy.has_remote_sources
        && !tunnel.has_remote_sources
        && namespace["requires_cached_validation"] == false;
    let mut snapshots = BTreeMap::new();
    for document in proxy.documents.iter().chain(&tunnel.documents) {
        if let Some(original) = snapshots.insert(document.path.clone(), document.original.clone()) {
            ensure!(
                original == document.original,
                "Configuration sources changed; reopen the editor"
            );
        }
    }
    let mut dependency_fingerprints = Vec::new();
    if references_complete {
        let dependencies = super::profile_import::local_profile_dependencies(profile_path)
            .map_err(|_| {
                anyhow!("Configuration dependencies are unavailable; reopen the editor")
            })?;
        for (path, bytes) in dependencies.documents {
            dependency_fingerprints.push(
                fingerprint(&path, Some(&bytes)).map_err(|_| {
                    anyhow!("Configuration dependencies changed; reopen the editor")
                })?,
            );
            if dependencies.configurations.contains(&path) {
                let canonical = path
                    .canonicalize()
                    .map_err(|_| anyhow!("Configuration dependency is unavailable"))?;
                let original = String::from_utf8(bytes)
                    .map_err(|_| anyhow!("Configuration source is not UTF-8"))?;
                if let Some(previous) = snapshots.insert(canonical, original.clone()) {
                    ensure!(
                        previous == original,
                        "Configuration sources changed; reopen the editor"
                    );
                }
            }
        }
    }
    ensure!(
        snapshots.len() <= 128
            && snapshots.values().map(String::len).sum::<usize>() <= 32 * 1024 * 1024,
        "Configuration sources exceed the draft limit"
    );
    let documents: Vec<_> = snapshots
        .into_iter()
        .map(|(path, original)| PolicyFileEdit {
            path,
            source: original.clone(),
            original,
        })
        .collect();
    let mut fingerprints = documents
        .iter()
        .map(|document| {
            fingerprint(&document.path, Some(document.original.as_bytes()))
                .map_err(|_| anyhow!("Configuration sources changed; reopen the editor"))
        })
        .collect::<Result<Vec<_>>>()?;
    fingerprints.extend(dependency_fingerprints);
    fingerprints.sort_by(|a, b| a.path.cmp(&b.path));
    for pair in fingerprints.windows(2) {
        ensure!(
            pair[0].path != pair[1].path || pair[0] == pair[1],
            "Configuration identity changed during discovery"
        );
    }
    fingerprints.dedup_by(|a, b| a.path == b.path);
    let source_targets = fingerprints
        .iter()
        .map(|file| {
            Ok(NamedTunnelSourceTarget {
                path: file.path.clone(),
                target: file
                    .path
                    .canonicalize()
                    .map_err(|_| anyhow!("Configuration source path is unavailable"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut shared_nodes = Vec::new();
    for source in &proxy.sources {
        let document = documents
            .iter()
            .find(|document| document.path == source.path)
            .ok_or_else(|| anyhow!("Node source snapshot is missing"))?;
        for entry in profile::proxy_profile_entries(&document.original)
            .map_err(|_| anyhow!("Invalid node declarations"))?
        {
            let Some(definition) = entry.definition else {
                references_complete = false;
                continue;
            };
            if definition.protocol.eq_ignore_ascii_case(section)
                && profile::proxy_editor_presentation(&definition)
                    .and_then(|presentation| presentation.effective_section_name)
                    .as_deref()
                    == Some(&name)
            {
                shared_nodes.push(NamedTunnelSharedNode {
                    path: source.path.clone(),
                    line: entry.line,
                    name: entry.name,
                    requirement: entry.requirement,
                });
            }
        }
    }
    let tunnel_sources = tunnel
        .sources
        .into_iter()
        .map(|source| NamedTunnelPhysicalSource {
            path: source.path,
            display_path: source.display_path,
            read_only: source.read_only,
            local_declarations: source.local_declarations,
        })
        .collect();
    let mut snapshot = NamedTunnelProxySources {
        profile_path: profile_path.into(),
        proxy_path: canonical_proxy,
        section: section.into(),
        name,
        proxy_read_only: selected.read_only,
        tunnel_sources,
        documents,
        fingerprints,
        source_targets,
        shared_nodes,
        references_complete,
        binding: String::new(),
    };
    snapshot.binding = hex::encode(Sha256::digest(serde_json::to_vec(&snapshot)?));
    recheck_fingerprints(&snapshot.fingerprints)?;
    recheck_targets(&snapshot.source_targets)?;
    ensure!(
        serde_json::to_value(
            profile::profile_section_source_catalog(profile_path, "Proxy", None)
                .map_err(|_| anyhow!("Node sources changed during discovery"))?
        )? == catalogs.0
            && serde_json::to_value(
                profile::profile_section_source_catalog(
                    profile_path,
                    section,
                    Some(&snapshot.name)
                )
                .map_err(|_| anyhow!("Named tunnel sources changed during discovery"))?
            )? == catalogs.1,
        "Configuration source paths changed during discovery"
    );
    ensure!(
        proxy_path.canonicalize().ok().as_ref() == Some(&snapshot.proxy_path),
        "Node source path changed; reopen the editor"
    );
    Ok(snapshot)
}

fn recheck_fingerprints(fingerprints: &[ProfileFileFingerprint]) -> Result<()> {
    for expected in fingerprints {
        ensure!(
            fingerprint(&expected.path, None)
                .map_err(|_| anyhow!("Configuration source is unavailable"))?
                == *expected,
            "Configuration source identity or contents changed; reopen the editor"
        );
    }
    Ok(())
}

/// Recheck a Core-generated plan immediately before writing and after complete
/// candidate validation. This is an I/O precondition, not publication authority:
/// the caller still owns full namespace validation and all-document rollback.
/// Only changed documents may acquire the transaction's new file identities.
pub fn verify_named_tunnel_proxy_edit_sources(
    plan: &BoundNamedTunnelProxyEditPlan,
    published: Option<&[PublishedNamedTunnelSource]>,
) -> Result<()> {
    verify_source_state(plan, published, false)
}

pub(in crate::runtime) fn verify_named_tunnel_proxy_restored_sources(
    plan: &BoundNamedTunnelProxyEditPlan,
    restored: &[PublishedNamedTunnelSource],
) -> Result<()> {
    verify_source_state(plan, Some(restored), true)
}

fn verify_source_state(
    plan: &BoundNamedTunnelProxyEditPlan,
    identities: Option<&[PublishedNamedTunnelSource]>,
    restored: bool,
) -> Result<()> {
    ensure!(
        plan.documents.len() <= 128,
        "Configuration publication plan exceeds the limit"
    );
    let phase = match (identities, restored) {
        (None, _) => ProfileSourceEditPhase::Original,
        (Some(identities), false) => ProfileSourceEditPhase::Published(identities),
        (Some(identities), true) => ProfileSourceEditPhase::Restored(identities),
    };
    verify_profile_source_edit(
        &plan.documents,
        &plan.fingerprints,
        &plan.source_targets,
        phase,
    )
}

/// A successful guarded rollback restores bytes but acquires new identities.
/// Rebind only those identities, after matching the entire original namespace.
/// The caller must supply identities captured by its own rollback transaction.
pub fn rebind_named_tunnel_proxy_sources_after_rollback(
    profile_path: &Path,
    proxy_path: &Path,
    definition: &ProxyDefinition,
    installed_dir: Option<&Path>,
    plan: &BoundNamedTunnelProxyEditPlan,
    restored: &[PublishedNamedTunnelSource],
    expected_binding: &str,
) -> Result<NamedTunnelProxySources> {
    verify_source_state(plan, Some(restored), true)?;
    let mut snapshot =
        read_named_tunnel_proxy_sources(profile_path, proxy_path, definition, installed_dir)?;
    let binding = std::mem::take(&mut snapshot.binding);
    let fingerprints = std::mem::replace(&mut snapshot.fingerprints, plan.fingerprints.clone());
    ensure!(
        hex::encode(Sha256::digest(serde_json::to_vec(&snapshot)?)) == expected_binding,
        "Configuration namespace changed after rollback; reopen the editor"
    );
    snapshot.fingerprints = fingerprints;
    snapshot.binding = binding;
    verify_source_state(plan, Some(restored), true)?;
    recheck_fingerprints(&snapshot.fingerprints)?;
    Ok(snapshot)
}

/// Rebuild from disk, rather than trusting client-supplied permissions or text.
/// The native publisher must still validate the full candidate namespace and
/// use these identities in its guarded all-document transaction.
pub fn plan_bound_named_tunnel_proxy_edit(
    draft: BoundNamedTunnelProxyDraft,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    let snapshot = read_named_tunnel_proxy_sources(
        &draft.profile_path,
        &draft.proxy_path,
        draft.mutation.definition(),
        draft.installed_dir.as_deref(),
    )?;
    plan_named_tunnel_proxy_edit_from_sources(draft, snapshot)
}

#[doc(hidden)]
#[derive(Serialize)]
/// Copy seeds are reconstructed from bound sources, never supplied by a client.
pub struct EditorNamedTunnelDraft {
    pub draft: BoundNamedTunnelProxyDraft,
    pub original_name: Option<String>,
    #[serde(skip)]
    pub copy_graph: Option<
        std::sync::Arc<super::profile_unlink_transaction::CachedNamedTunnelCopyGraphSources>,
    >,
}

pub(in crate::runtime) fn plan_named_tunnel_proxy_edit_from_sources(
    draft: BoundNamedTunnelProxyDraft,
    snapshot: NamedTunnelProxySources,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    plan_named_tunnel_proxy_edit_from_sources_with_seed(draft, snapshot, None)
}

pub(in crate::runtime) fn plan_named_tunnel_proxy_edit_from_sources_with_seed(
    draft: BoundNamedTunnelProxyDraft,
    snapshot: NamedTunnelProxySources,
    seed: Option<PolicyFileEdit>,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    ensure!(
        snapshot.binding == draft.expected_binding,
        "Configuration sources changed; reopen the editor"
    );
    ensure!(!snapshot.proxy_read_only, "Node source is read-only");
    let modifies_tunnel = seed.is_some()
        || draft.tunnel_sources.iter().any(|source| {
            !source.changes.is_empty()
                || !source.declarations.is_empty()
                || !source.blocks.is_empty()
        });
    if modifies_tunnel {
        ensure!(
            snapshot.references_complete,
            "Complete node references are unavailable; repair or resolve the configuration sources before editing named tunnel fields"
        );
        let other_nodes = snapshot
            .shared_nodes
            .iter()
            .any(|node| match &draft.mutation {
                ProxyDraftMutation::Update { line, .. } => {
                    node.path != snapshot.proxy_path || node.line != *line
                }
                ProxyDraftMutation::Add { .. } | ProxyDraftMutation::Duplicate { .. } => true,
            });
        ensure!(
            !other_nodes || draft.acknowledge_shared_references,
            "Named tunnel fields are shared with other nodes; confirm the affected references"
        );
    }
    for source in &draft.tunnel_sources {
        ensure!(
            snapshot
                .tunnel_sources
                .iter()
                .any(|physical| physical.path == source.path && !physical.read_only),
            "Tunnel source is read-only or no longer belongs to this configuration"
        );
    }
    let plan = super::named_tunnel_proxy_editor::plan_named_tunnel_proxy_edit_with_seed(
        NamedTunnelProxyDraft {
            documents: snapshot.documents,
            proxy_path: snapshot.proxy_path,
            mutation: draft.mutation,
            tunnel_sources: draft.tunnel_sources,
        },
        seed,
    )?;
    recheck_fingerprints(&snapshot.fingerprints)?;
    recheck_targets(&snapshot.source_targets)?;
    Ok(BoundNamedTunnelProxyEditPlan {
        documents: plan.documents,
        fingerprints: snapshot.fingerprints,
        source_targets: snapshot.source_targets,
        section: plan.section,
        name: plan.name,
        binding: snapshot.binding,
    })
}

#[derive(Serialize)]
pub struct CopiedNamedTunnelProxyDraft {
    pub draft: super::profile_section_preview::NewNamedTunnelProxyDraft,
    pub original_name: String,
    pub target_path: PathBuf,
    pub source: String,
}

/// A preview only. The publisher regenerates the seed from bound originals;
/// neither the preview nor the planner trusts replacement text from a client.
pub async fn prepare_copied_named_tunnel_proxy(
    profile_path: &Path,
    proxy_path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    mut definition: ProxyDefinition,
) -> Result<CopiedNamedTunnelProxyDraft> {
    ensure!(
        definition.protocol.eq_ignore_ascii_case("wireguard")
            || definition.protocol.eq_ignore_ascii_case("tailscale"),
        "Independent copy requires a named tunnel node"
    );
    let original_name = profile::proxy_editor_presentation(&definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    definition
        .parameters
        .retain(|(key, _)| !key.eq_ignore_ascii_case("section-name"));
    let draft = super::profile_section_preview::prepare_new_named_tunnel_proxy(
        profile_path,
        proxy_path,
        cache_root,
        installed_dir,
        definition,
    )
    .await?;
    let seed = if let Some(snapshot) = draft.sources.as_ref() {
        local_named_tunnel_copy_seed(snapshot, &original_name)?
    } else if let Some(cached) = draft.cached_sources.as_ref() {
        super::profile_section_preview::cached_named_tunnel_copy_seed(
            &cached.sources,
            cache_root,
            installed_dir,
            &cached.namespace_binding,
            &original_name,
        )
        .await?
    } else {
        return Err(anyhow!("Copy sources are unavailable"));
    };
    let snapshot = draft
        .sources
        .as_ref()
        .or_else(|| draft.cached_sources.as_ref().map(|cached| &cached.sources))
        .ok_or_else(|| anyhow!("Copy sources are unavailable"))?;
    recheck_fingerprints(&snapshot.fingerprints)?;
    recheck_targets(&snapshot.source_targets)?;
    let result = CopiedNamedTunnelProxyDraft {
        draft,
        original_name,
        target_path: seed.path,
        source: seed.source,
    };
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Copied tunnel draft exceeds the source limit"
    );
    Ok(result)
}

pub fn plan_bound_copied_named_tunnel_proxy_edit(
    draft: BoundNamedTunnelProxyDraft,
    original_name: &str,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    let snapshot = read_named_tunnel_proxy_sources(
        &draft.profile_path,
        &draft.proxy_path,
        draft.mutation.definition(),
        draft.installed_dir.as_deref(),
    )?;
    ensure!(
        snapshot.binding == draft.expected_binding,
        "Configuration sources changed; reopen the editor"
    );
    validate_copy_origin(&draft, &snapshot, original_name)?;
    let seed = local_named_tunnel_copy_seed(&snapshot, original_name)?;
    plan_named_tunnel_proxy_edit_from_sources_with_seed(draft, snapshot, Some(seed))
}

pub(in crate::runtime) fn validate_copy_origin(
    draft: &BoundNamedTunnelProxyDraft,
    snapshot: &NamedTunnelProxySources,
    original_name: &str,
) -> Result<()> {
    let ProxyDraftMutation::Duplicate {
        line,
        expected_raw_line,
        ..
    } = &draft.mutation
    else {
        return Err(anyhow!("Independent copy requires a duplicated node"));
    };
    let document = snapshot
        .documents
        .iter()
        .find(|document| document.path == snapshot.proxy_path)
        .ok_or_else(|| anyhow!("Node source is missing"))?;
    let entry = profile::proxy_profile_entries(&document.original)
        .map_err(|_| anyhow!("Invalid node source"))?
        .into_iter()
        .find(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
        .ok_or_else(|| anyhow!("Original node changed; reopen the editor"))?;
    let original = entry
        .definition
        .ok_or_else(|| anyhow!("Original node is invalid"))?;
    ensure!(
        original.protocol.eq_ignore_ascii_case(&snapshot.section)
            && profile::proxy_editor_presentation(&original)
                .and_then(|presentation| presentation.effective_section_name)
                .as_deref()
                == Some(original_name),
        "Copy origin no longer matches the original node"
    );
    Ok(())
}

fn local_named_tunnel_copy_seed(
    snapshot: &NamedTunnelProxySources,
    original_name: &str,
) -> Result<PolicyFileEdit> {
    ensure!(
        matches!(snapshot.section.as_str(), "WireGuard" | "Tailscale")
            && snapshot.references_complete
            && !snapshot.proxy_read_only,
        "Independent copy requires complete editable local sources"
    );
    let profile = profile::parse_file(
        &snapshot.profile_path,
        &profile::ParseOptions {
            keep_comments: true,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Copy namespace is unavailable"))?;
    validate_copy_namespace(snapshot, &profile, original_name)?;
    let catalog = profile::profile_section_source_catalog(
        &snapshot.profile_path,
        &snapshot.section,
        Some(original_name),
    )
    .map_err(|_| anyhow!("Copy origin sources are unavailable"))?;
    ensure!(
        !catalog.has_remote_sources,
        "Copy origin requires materialized cached sources"
    );
    for document in &catalog.documents {
        ensure!(
            snapshot
                .documents
                .iter()
                .any(|bound| bound.path == document.path && bound.original == document.original),
            "Copy origin changed; reopen the editor"
        );
    }
    let fragment = materialize_copy_fragment(
        &profile,
        &local_copy_documents(snapshot, &profile, original_name)?,
        &snapshot.section,
        original_name,
        &snapshot.name,
    )
    .map_err(|_| anyhow!("Copy origin requires fully materialized tunnel declarations"))?;
    append_copy_fragment(snapshot, &fragment)
}

pub(in crate::runtime) fn materialize_copy_fragment(
    profile: &profile::Profile,
    documents: &[PolicyFileEdit],
    section: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    match section {
        "WireGuard" => profile::materialize_wireguard_profile_fragment(
            profile,
            documents,
            original_name,
            new_name,
        ),
        "Tailscale" => profile::materialize_tailscale_profile_fragment(
            profile,
            documents,
            original_name,
            new_name,
        ),
        _ => Err("Independent copy requires a named tunnel section".into()),
    }
}

fn local_copy_documents(
    snapshot: &NamedTunnelProxySources,
    profile: &profile::Profile,
    original_name: &str,
) -> Result<Vec<PolicyFileEdit>> {
    let mut origins = BTreeSet::new();
    for block in profile
        .sections_named(&snapshot.section)
        .filter(|block| block.arg.as_deref() == Some(original_name))
    {
        origins.extend(block.file.iter().cloned());
        origins.extend(
            block
                .entries
                .iter()
                .filter_map(|entry| entry.file())
                .cloned(),
        );
    }
    ensure!(
        origins.len() <= 128,
        "Copy sources exceed the document limit"
    );
    origins
        .into_iter()
        .map(|origin| {
            let canonical = origin
                .canonicalize()
                .map_err(|_| anyhow!("Copy source path is unavailable"))?;
            let bound = snapshot
                .documents
                .iter()
                .find(|document| document.path == canonical)
                .ok_or_else(|| anyhow!("Copy source no longer belongs to this configuration"))?;
            Ok(PolicyFileEdit {
                path: origin,
                original: bound.original.clone(),
                source: bound.original.clone(),
            })
        })
        .collect()
}

pub(in crate::runtime) fn validate_copy_namespace(
    snapshot: &NamedTunnelProxySources,
    profile: &profile::Profile,
    original_name: &str,
) -> Result<()> {
    ensure!(
        matches!(snapshot.section.as_str(), "WireGuard" | "Tailscale")
            && snapshot.references_complete
            && !snapshot.proxy_read_only
            && !snapshot.name.eq_ignore_ascii_case(original_name),
        "Independent copy requires complete editable sources and a new section name"
    );
    ensure!(
        !profile
            .sections_named(&snapshot.section)
            .any(|section| section
                .arg
                .as_ref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&snapshot.name))),
        "Copy section name is already in use"
    );
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            let profile::Entry::Named { body, .. } = entry else {
                continue;
            };
            let node = profile::parse_proxy_definition(body)
                .map_err(|_| anyhow!("Node reference inventory is incomplete"))?;
            ensure!(
                !node.protocol.eq_ignore_ascii_case(&snapshot.section)
                    || !profile::proxy_editor_presentation(&node)
                        .and_then(|presentation| presentation.effective_section_name)
                        .is_some_and(|name| name.eq_ignore_ascii_case(&snapshot.name)),
                "Copy section name is already referenced by another node"
            );
        }
    }
    Ok(())
}

pub(in crate::runtime) fn append_copy_fragment(
    snapshot: &NamedTunnelProxySources,
    fragment: &str,
) -> Result<PolicyFileEdit> {
    let root = snapshot
        .profile_path
        .canonicalize()
        .map_err(|_| anyhow!("Copy destination is unavailable"))?;
    let target = snapshot
        .documents
        .iter()
        .find(|document| document.path == root)
        .ok_or_else(|| anyhow!("Copy destination is unavailable"))?;
    ensure!(
        snapshot
            .tunnel_sources
            .iter()
            .any(|source| source.path == target.path && !source.read_only),
        "Copy destination is read-only"
    );
    let ending = if target.original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let separator = if target.original.is_empty() || target.original.ends_with('\n') {
        ""
    } else {
        ending
    };
    ensure!(
        target
            .original
            .len()
            .saturating_add(separator.len())
            .saturating_add(fragment.len())
            <= 8 * 1024 * 1024,
        "Copy destination exceeds the size limit"
    );
    let source = format!("{}{separator}{fragment}", target.original);
    Ok(PolicyFileEdit {
        path: target.path.clone(),
        original: target.original.clone(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileValueChange;

    #[test]
    fn wildcard_named_tunnel_edit_targets_the_defining_file() {
        let fixture = Fixture::new();
        let root_text = "[Proxy]\nLocal = tailscale,section-name=shared\n[Tailscale *]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n";
        let root = fixture.write("Root.conf", root_text);
        let tunnel_text = "[Tailscale shared]\ninteractive-login=true\nmtu=1280\n[Tailscale Other]\ninteractive-login=true\nmtu=1400\n[General]\nloglevel=info\n";
        let tunnel = fixture.write("Tunnel.dconf", tunnel_text);
        let entry = profile::proxy_profile_entries(root_text).unwrap().remove(0);
        let definition = entry.definition.unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &root, &definition, None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(snapshot.shared_nodes.len(), 1);
        assert_eq!(snapshot.tunnel_sources.len(), 2);
        assert_eq!(snapshot.tunnel_sources[0].local_declarations, 0);
        assert_eq!(snapshot.tunnel_sources[1].path, tunnel);
        assert!(!snapshot.tunnel_sources[1].read_only);
        let plan = plan_bound_named_tunnel_proxy_edit(BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: tunnel.clone(),
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1320".into()),
                }],
                declarations: vec![],
                blocks: vec![],
            }],
            acknowledge_shared_references: false,
        })
        .unwrap();
        let changed = plan
            .documents
            .iter()
            .find(|doc| doc.path == tunnel)
            .unwrap();
        assert_eq!(
            changed.source,
            tunnel_text.replacen("mtu=1280", "mtu=1320", 1)
        );
        assert_eq!(
            plan.documents
                .iter()
                .find(|doc| doc.path == root)
                .unwrap()
                .source,
            root_text
        );
        let candidate = profile::parse_file_with_local_sources(
            &root,
            &profile::ParseOptions::default(),
            plan.documents
                .iter()
                .map(|doc| (doc.path.clone(), doc.source.clone()))
                .collect(),
        )
        .unwrap();
        assert_eq!(
            profile::profile_named_section_names(&candidate, "Tailscale").unwrap(),
            ["shared", "Other"]
        );
        assert_eq!(std::fs::read_to_string(root).unwrap(), root_text);
        assert_eq!(std::fs::read_to_string(tunnel).unwrap(), tunnel_text);
    }

    #[tokio::test]
    async fn tailscale_copy_binds_local_sources_and_keeps_login_state_out_of_the_plan() {
        let fixture = Fixture::new();
        let source = "[Proxy]\r\nOriginal = tailscale,section-name=shared\r\n[Tailscale shared]\r\ninteractive-login = true\r\n#!include Tunnel.dconf\r\n";
        let root = fixture.write("Example.conf", source);
        let detached = "[Tailscale shared]\r\ncontrol-url = https://control.example.test/ # keep\r\nmtu = 1280 #!MACOS-ONLY\r\n";
        let child = fixture.write("Tunnel.dconf", detached);
        let state = fixture.write("identity.state", "mock-secret");
        let definition = profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            definition,
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        assert_eq!(snapshot.section, "Tailscale");
        assert_ne!(snapshot.name, "shared");
        assert!(!prepared.source[source.len()..].contains("#!include"));
        assert!(prepared.source[source.len()..].contains("#!MACOS-ONLY"));
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        let candidate = &plan
            .documents
            .iter()
            .find(|doc| doc.path == root)
            .unwrap()
            .source;
        assert!(candidate.contains("Independent = tailscale"));
        assert_eq!(
            profile::tailscale_profile_entries(candidate, &snapshot.name)
                .unwrap()
                .len(),
            3
        );
        assert!(plan.documents.iter().all(|doc| doc.path != state));
        assert!(
            plan.documents
                .iter()
                .filter(|doc| doc.path != root)
                .all(|doc| doc.source == doc.original)
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), detached);
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "mock-secret");
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let fields = profile::tailscale_profile_entries(&prepared.source, &snapshot.name).unwrap();
        let mtu = fields.iter().find(|field| field.key == "mtu").unwrap();
        let edited = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(
                snapshot,
                &prepared.draft.definition,
                vec![NamedTunnelSourceDraft {
                    path: root.clone(),
                    section: "Tailscale".into(),
                    name: snapshot.name.clone(),
                    changes: vec![],
                    declarations: vec![profile::ProfileEntryValueChange {
                        line: mtu.line,
                        expected_raw_line: mtu.raw_line.clone(),
                        value: "1300".into(),
                    }],
                    blocks: vec![],
                }],
            ),
            "shared",
        )
        .unwrap();
        assert!(
            edited
                .documents
                .iter()
                .find(|doc| doc.path == root)
                .unwrap()
                .source
                .contains("mtu = 1300 #!MACOS-ONLY")
        );
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "other",
            )
            .is_err()
        );
        std::fs::write(&child, detached.replace("1280", "1300")).unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared",
            )
            .is_err()
        );
    }

    fn independent_copy_request(
        snapshot: &NamedTunnelProxySources,
        definition: &ProxyDefinition,
        tunnel_sources: Vec<NamedTunnelSourceDraft>,
    ) -> BoundNamedTunnelProxyDraft {
        let source = snapshot
            .documents
            .iter()
            .find(|document| document.path == snapshot.proxy_path)
            .unwrap();
        let entry = profile::proxy_profile_entries(&source.original)
            .unwrap()
            .remove(0);
        BoundNamedTunnelProxyDraft {
            profile_path: snapshot.profile_path.clone(),
            proxy_path: snapshot.proxy_path.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Independent".into(),
                definition: definition.clone(),
            },
            tunnel_sources,
            acknowledge_shared_references: false,
        }
    }

    #[tokio::test]
    async fn independent_copy_publishes_node_and_unchanged_fields_and_recovers_rollback() {
        let fixture = Fixture::new();
        let root_source = "# keep root\r\n[WireGuard shared]\r\n#!include Tunnel.dconf\r\n[Proxy]\r\n#!include Nodes.dconf\r\n[Rule]\r\nFINAL,DIRECT";
        let root = fixture.write("Example.conf", root_source);
        let nodes_source = "[Proxy]\r\nOriginal = WireGuard, section-name=wrong, SECTION-NAME=shared, test-url=https://example.test/, custom= #!MACOS-ONLY\r\nOther = wireguard, section-name=shared\r\n";
        let nodes = fixture.write("Nodes.dconf", nodes_source);
        let key = "01".repeat(32);
        let tunnel_source = format!(
            "[WireGuard shared] # header note\r\n# keep tunnel\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\nmtu = 1280 # keep mtu\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\r\n"
        );
        let tunnel = fixture.write("Tunnel.dconf", &tunnel_source);
        let original = profile::proxy_profile_entries(nodes_source)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &nodes,
            &fixture.0.join("cache"),
            None,
            original,
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        assert!(prepared.draft.cached_sources.is_none());
        assert!(snapshot.shared_nodes.is_empty());
        assert_eq!(prepared.original_name, "shared");
        assert_eq!(prepared.target_path, root);
        assert!(prepared.source.starts_with(root_source));
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&nodes).unwrap(), nodes_source);
        let unchanged = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert_eq!(
            unchanged
                .documents
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
            prepared.source
        );
        assert_eq!(
            unchanged
                .documents
                .iter()
                .find(|document| document.path == tunnel)
                .unwrap()
                .source,
            tunnel_source
        );
        let entries = profile::wireguard_profile_entries(&prepared.source, &snapshot.name).unwrap();
        let mtu = entries.iter().find(|entry| entry.key == "mtu").unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(
                snapshot,
                &prepared.draft.definition,
                vec![NamedTunnelSourceDraft {
                    blocks: vec![],
                    path: root.clone(),
                    section: "WireGuard".into(),
                    name: snapshot.name.clone(),
                    changes: vec![],
                    declarations: vec![profile::ProfileEntryValueChange {
                        line: mtu.line,
                        expected_raw_line: mtu.raw_line.clone(),
                        value: "1300".into(),
                    }],
                }],
            ),
            "shared",
        )
        .unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let published = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&published)).unwrap();
        assert_eq!(std::fs::read_to_string(&tunnel).unwrap(), tunnel_source);
        let saved_root = std::fs::read_to_string(&root).unwrap();
        assert!(saved_root.starts_with(root_source));
        assert!(saved_root.contains("mtu = 1300 # keep mtu\r\n"));
        let saved_nodes = std::fs::read_to_string(&nodes).unwrap();
        assert!(saved_nodes.contains("section-name=shared\r\n"));
        assert_eq!(
            profile::proxy_profile_entries(&saved_nodes).unwrap().len(),
            3
        );
        let restored = restore(&plan);
        let rebound = rebind_named_tunnel_proxy_sources_after_rollback(
            &root,
            &nodes,
            &prepared.draft.definition,
            None,
            &plan,
            &restored,
            &snapshot.binding,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&nodes).unwrap(), nodes_source);
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        let retried = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(&rebound, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert_eq!(
            retried
                .documents
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
            prepared.source
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn independent_copy_preserves_annotations_through_logical_source_aliases() {
        let fixture = Fixture::new();
        let original = "[Proxy]\r\nOriginal = wireguard, section-name=shared\r\n[WireGuard shared] # root annotation\r\nmtu = 1280 # root field\r\n#!include Fields.dconf\r\n";
        let root = fixture.write("Example.conf", original);
        let child_source = "[WireGuard shared]\r\n# child comment\r\nprefer-ipv6 = true #!MACOS-ONLY\r\nunknown = # empty\r\n";
        let child = fixture.write("Fields.dconf", child_source);
        let alias = fixture.0.join("Access");
        std::os::unix::fs::symlink(&fixture.0, &alias).unwrap();
        let logical_root = alias.join("Example.conf");
        let definition = profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &logical_root,
            &logical_root,
            &fixture.0.join("cache"),
            None,
            definition,
        )
        .await
        .unwrap();
        assert!(prepared.source.contains("# root annotation\r\n"));
        assert!(prepared.source.contains("mtu = 1280 # root field\r\n"));
        assert!(prepared.source.contains(
            "# child comment\r\nprefer-ipv6 = true #!MACOS-ONLY\r\nunknown = # empty\r\n"
        ));
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(plan.documents.iter().any(|document| document.path == root
            && document.source.contains("mtu = 1280 # root field\r\n")));
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        std::fs::remove_file(&alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
    }

    #[tokio::test]
    async fn independent_copy_rejects_changed_origins_shared_destinations_and_incomplete_sources() {
        let fixture = Fixture::new();
        let root_source =
            "[WireGuard shared]\nmtu = 1280\n[Proxy]\nOriginal = wireguard, section-name=shared";
        let root = fixture.write("Example.conf", root_source);
        let original = profile::proxy_profile_entries(root_source)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            original.clone(),
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(plan.documents[0].source.contains("[WireGuard WireGuard]"));
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "other"
            )
            .is_err()
        );
        std::fs::write(&root, root_source.replace("1280", "1300")).unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        let conflicting = format!(
            "{root_source}\nOrphan = wireguard, section-name={}\n",
            snapshot.name.to_ascii_lowercase()
        );
        std::fs::write(&root, conflicting).unwrap();
        let fresh = read_named_tunnel_proxy_sources(&root, &root, &prepared.draft.definition, None)
            .unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(&fresh, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        std::fs::write(&root, "[WireGuard shared]\nmtu = 1280\n#!include Fields.dconf\n[Proxy]\nOriginal = wireguard, section-name=shared\n").unwrap();
        fixture.write("Fields.dconf", "[WireGuard shared]\n# leaf comment\nprefer-ipv6 = true #!MACOS-ONLY\n#!include Deep.dconf\n");
        let deep = fixture.write(
            "Deep.dconf",
            "[WireGuard shared]\r\nunknown = # empty value\r\npeer = (public-key=mock-key)\r\n",
        );
        let materialized = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            original.clone(),
        )
        .await
        .unwrap();
        let copied = profile::wireguard_profile_entries(
            &materialized.source,
            &materialized.draft.sources.as_ref().unwrap().name,
        )
        .unwrap();
        assert_eq!(
            copied
                .iter()
                .map(|entry| (entry.key.as_str(), entry.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("mtu", "1280"),
                ("prefer-ipv6", "true"),
                ("unknown", ""),
                ("peer", "(public-key=mock-key)")
            ]
        );
        assert!(materialized.source.contains("# leaf comment\n"));
        assert!(materialized.source.contains("unknown = # empty value\r\n"));
        assert_eq!(copied[1].requirement.as_deref(), Some("#!MACOS-ONLY"));
        let multi_snapshot = materialized.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(multi_snapshot, &materialized.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(
            plan.documents
                .iter()
                .filter(|doc| doc.path != root)
                .all(|doc| doc.source == doc.original)
        );
        std::fs::write(&deep, "[WireGuard shared]\nunknown = changed\n").unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(multi_snapshot, &materialized.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        std::fs::write(&root, "[Proxy]\nOriginal = wireguard, section-name=shared\n[WireGuard shared]\n#!include https://config.example.test/tunnel\n").unwrap();
        assert!(
            prepare_copied_named_tunnel_proxy(
                &root,
                &root,
                &fixture.0.join("cache"),
                None,
                original
            )
            .await
            .is_err()
        );
        assert!(!fixture.0.join("cache").exists());
    }

    fn publish(plan: &BoundNamedTunnelProxyEditPlan) -> Vec<PublishedNamedTunnelSource> {
        plan.documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let temporary = doc.path.with_extension("publication");
                std::fs::write(&temporary, &doc.source).unwrap();
                std::fs::rename(temporary, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: fingerprint(&doc.path, None).unwrap().identity.unwrap(),
                }
            })
            .collect()
    }

    fn restore(plan: &BoundNamedTunnelProxyEditPlan) -> Vec<PublishedNamedTunnelSource> {
        plan.documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let temporary = doc.path.with_extension("rollback");
                std::fs::write(&temporary, &doc.original).unwrap();
                std::fs::rename(temporary, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: fingerprint(&doc.path, None).unwrap().identity.unwrap(),
                }
            })
            .collect()
    }

    #[test]
    fn rollback_rebind_preserves_draft_preconditions_and_rejects_old_binding() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        publish(&plan);
        let restored = restore(&plan);
        let rebound = rebind_named_tunnel_proxy_sources_after_rollback(
            &root,
            &nodes,
            &definition(),
            None,
            &plan,
            &restored,
            &snapshot.binding,
        )
        .unwrap();
        assert_ne!(rebound.binding, snapshot.binding);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        let retry = plan_bound_named_tunnel_proxy_edit(draft(&rebound, &tunnel, true)).unwrap();
        assert_eq!(
            serde_json::to_value(&retry.documents).unwrap(),
            serde_json::to_value(&plan.documents).unwrap()
        );
        verify_named_tunnel_proxy_edit_sources(&retry, None).unwrap();
        for document in &retry.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
        }
    }

    #[test]
    fn rollback_rebind_requires_restored_bytes_and_exact_transaction_identities() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        let published = publish(&plan);
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &published,
                &snapshot.binding,
            )
            .is_err()
        );
        let restored = restore(&plan);
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &[],
                &snapshot.binding,
            )
            .is_err()
        );
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &published,
                &snapshot.binding,
            )
            .is_err()
        );
        let temporary = fixture.write(
            "replacement.conf",
            &std::fs::read_to_string(&tunnel).unwrap(),
        );
        std::fs::rename(temporary, &tunnel).unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
    }

    #[test]
    fn rollback_rebind_cannot_accept_other_dependency_or_namespace_changes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        publish(&plan);
        let restored = restore(&plan);
        let other = fixture.write(
            "Other.conf",
            "[Proxy]\nExample = tailscale, section-name=shared\n[Tailscale shared]\nmtu=1280\n",
        );
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &other,
                &other,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
        let wrong = profile::parse_proxy_definition("tailscale, section-name=wrong").unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &wrong,
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
        let rules = fixture.0.join("rules.conf");
        let replacement = fixture.write(
            "replacement.conf",
            &std::fs::read_to_string(&rules).unwrap(),
        );
        std::fs::rename(replacement, &rules).unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(unix)]
    fn publication_rechecks_candidate_bodies_identities_and_untouched_dependencies() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&[])).is_err());
        fixture.write("rules.conf", "[Rule]\nFINAL,REJECT\n");
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
        fixture.write("rules.conf", "[Rule]\nFINAL,DIRECT\n");
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        let contents = std::fs::read(&tunnel).unwrap();
        let other = fixture.0.join("replacement.conf");
        std::fs::write(&other, contents).unwrap();
        std::fs::rename(other, tunnel).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn publication_rechecks_raw_ruleset_resource_after_async_validation() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        fixture.write(
            "rules.conf",
            "[Rule]\nRULE-SET,domains.list,DIRECT\nFINAL,DIRECT\n",
        );
        let resource = fixture.write("domains.list", "DOMAIN,example.test\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        assert!(!plan.documents.iter().any(|doc| doc.path == resource));
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        fixture.write("domains.list", "DOMAIN,changed.example.test\n");
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn logical_include_retarget_is_rejected_even_for_same_inode_and_contents() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let alias = fixture.0.join("tunnel-link.conf");
        symlink(&tunnel, &alias).unwrap();
        let original = std::fs::read_to_string(&root).unwrap();
        std::fs::write(
            &root,
            original.replace("include tunnel.conf", "include tunnel-link.conf"),
        )
        .unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let hardlink = fixture.0.join("same-inode.conf");
        std::fs::hard_link(&tunnel, &hardlink).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&hardlink, &alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
        std::fs::remove_file(&alias).unwrap();
        symlink(&tunnel, &alias).unwrap();
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        std::fs::remove_file(&hardlink).unwrap();
        std::fs::hard_link(&tunnel, &hardlink).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&hardlink, &alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-tunnel-draft-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
        fn write(&self, name: &str, source: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, source).unwrap();
            path
        }
        fn setup(&self) -> (PathBuf, PathBuf, PathBuf) {
            let root = self.write("Example.conf", "[Proxy]\n#!include nodes.conf\n[Tailscale shared]\n#!include tunnel.conf\n[Rule]\n#!include rules.conf\n");
            let nodes = self.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\nOther = Tailscale, section-name=wrong, SECTION-NAME=shared\n");
            let tunnel = self.write(
                "tunnel.conf",
                "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n",
            );
            self.write("rules.conf", "[Rule]\nFINAL,DIRECT\n");
            (root, nodes, tunnel)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn definition() -> ProxyDefinition {
        profile::parse_proxy_definition("tailscale, section-name=shared").unwrap()
    }
    fn draft(
        snapshot: &NamedTunnelProxySources,
        tunnel: &Path,
        acknowledge: bool,
    ) -> BoundNamedTunnelProxyDraft {
        let source = snapshot
            .documents
            .iter()
            .find(|document| document.path == snapshot.proxy_path)
            .unwrap();
        let entry = profile::proxy_profile_entries(&source.original)
            .unwrap()
            .remove(0);
        let mut definition = entry.definition.unwrap();
        definition
            .parameters
            .push(("test-timeout".into(), "3".into()));
        BoundNamedTunnelProxyDraft {
            profile_path: snapshot.profile_path.clone(),
            proxy_path: snapshot.proxy_path.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: tunnel.into(),
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: acknowledge,
        }
    }

    #[test]
    fn binding_covers_local_dependencies_and_shared_references_without_writes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(
            snapshot
                .shared_nodes
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["Example", "Other"]
        );
        assert!(
            snapshot
                .documents
                .iter()
                .any(|document| document.path == fixture.0.join("rules.conf"))
        );
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, false)).is_err());
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
            assert!(
                plan.fingerprints
                    .iter()
                    .any(|fingerprint| fingerprint.path == document.path)
            );
        }
        assert_eq!(
            plan.documents
                .iter()
                .find(|document| document.path == tunnel)
                .unwrap()
                .source,
            "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1300\n"
        );
        assert!(
            plan.documents
                .iter()
                .find(|document| document.path == nodes)
                .unwrap()
                .source
                .contains("test-timeout=3")
        );
    }

    #[test]
    fn block_only_edits_require_complete_and_acknowledged_shared_references() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\n#!include nodes.conf\n[WireGuard shared]\n#!include tunnel.conf\n[Rule]\nFINAL,DIRECT\n");
        let nodes = fixture.write("nodes.conf", "[Proxy]\nExample = wireguard, section-name=shared\nOther = wireguard, section-name=shared\n");
        let key = "01".repeat(32);
        let original = format!(
            "[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n[WireGuard shared] # second\nmtu = 1400\n"
        );
        let tunnel = fixture.write("tunnel.conf", &original);
        let definition = profile::parse_proxy_definition("wireguard, section-name=shared").unwrap();
        let request = |snapshot: &NamedTunnelProxySources, acknowledge| {
            let document = snapshot
                .documents
                .iter()
                .find(|doc| doc.path == nodes)
                .unwrap();
            let entry = profile::proxy_profile_entries(&document.original)
                .unwrap()
                .remove(0);
            let blocks = profile::wireguard_editor_blocks(&original, "shared", true).unwrap();
            BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: nodes.clone(),
                installed_dir: None,
                expected_binding: snapshot.binding.clone(),
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: entry.definition.unwrap(),
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: tunnel.clone(),
                    section: "WireGuard".into(),
                    name: "shared".into(),
                    changes: vec![],
                    declarations: vec![],
                    blocks: vec![crate::runtime::WireGuardBlockChange {
                        header_line: blocks[1].header_line,
                        expected_header_raw: blocks[1].header_raw.clone(),
                        changes: vec![ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: "1400".into(),
                            value: Some("1420".into()),
                        }],
                        declarations: vec![],
                    }],
                }],
                acknowledge_shared_references: acknowledge,
            }
        };
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition, None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(snapshot.shared_nodes.len(), 2);
        let error = plan_bound_named_tunnel_proxy_edit(request(&snapshot, false))
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("confirm the affected references")
        );
        let plan = plan_bound_named_tunnel_proxy_edit(request(&snapshot, true)).unwrap();
        let candidate = plan
            .documents
            .iter()
            .find(|doc| doc.path == tunnel)
            .unwrap();
        assert_eq!(
            candidate.source,
            original.replace("mtu = 1400", "mtu = 1420")
        );
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
        }
        fixture.write("nodes.conf", "[Proxy]\nExample = wireguard, section-name=shared\n#!include https://config.example.test/nodes\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition, None).unwrap();
        assert!(!snapshot.references_complete);
        let error = plan_bound_named_tunnel_proxy_edit(request(&snapshot, true))
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("Complete node references are unavailable")
        );
        assert_eq!(std::fs::read_to_string(tunnel).unwrap(), original);
    }

    #[test]
    fn unchanged_root_does_not_hide_dependency_changes_or_same_content_replacement() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        fixture.write("rules.conf", "[Rule]\nFINAL,REJECT\n");
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        // Same-content replacement is detected through the file identity,
        // which only POSIX sources record.
        #[cfg(unix)]
        {
            let snapshot =
                read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
            let contents = std::fs::read_to_string(&tunnel).unwrap();
            let replacement = fixture.write("replacement.conf", &contents);
            std::fs::rename(replacement, &tunnel).unwrap();
            assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        }
    }

    #[test]
    fn authoritative_permissions_and_source_membership_reject_client_paths() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let unrelated = fixture.write(
            "unrelated.conf",
            "[Proxy]\nUnrelated = tailscale, section-name=shared\n",
        );
        assert!(read_named_tunnel_proxy_sources(&root, &unrelated, &definition(), None).is_err());
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let mut request = draft(&snapshot, &tunnel, true);
        request.tunnel_sources[0].path = unrelated;
        assert!(plan_bound_named_tunnel_proxy_edit(request).is_err());
        fixture.write("tunnel.conf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(
            snapshot
                .tunnel_sources
                .iter()
                .find(|source| source.path == tunnel)
                .unwrap()
                .read_only
        );
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        fixture.write("nodes.conf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy]\nExample = tailscale, section-name=shared\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(snapshot.proxy_read_only);
        let mut request = draft(&snapshot, &tunnel, true);
        request.tunnel_sources.clear();
        assert!(plan_bound_named_tunnel_proxy_edit(request).is_err());
    }

    #[test]
    fn unresolved_remote_references_are_visible_and_cannot_approve_tunnel_changes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        fixture.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\n#!include https://config.example.test/nodes\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(!snapshot.references_complete);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        fixture.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\nInvalid = http, proxy.example.test, invalid\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(!snapshot.references_complete);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
    }

    #[test]
    fn new_node_and_new_named_section_share_a_single_guarded_plan() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "# keep\r\n[Rule]\r\nFINAL,DIRECT\r\n");
        let definition = profile::parse_proxy_definition("tailscale, section-name=new").unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &root, &definition, None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding,
            mutation: ProxyDraftMutation::Add {
                name: "Example".into(),
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: root.clone(),
                section: "Tailscale".into(),
                name: "new".into(),
                changes: vec![ProfileValueChange {
                    key: "auth-key".into(),
                    expected_value: "".into(),
                    value: Some("mock-secret".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: false,
        })
        .unwrap();
        assert_eq!(plan.documents.len(), 1);
        assert!(plan.documents[0].source.contains("[Tailscale new]\r\n"));
        assert!(
            plan.documents[0]
                .source
                .contains("Example = tailscale, section-name=new\r\n")
        );
        assert_eq!(
            std::fs::read_to_string(root).unwrap(),
            plan.documents[0].original
        );
    }
}
