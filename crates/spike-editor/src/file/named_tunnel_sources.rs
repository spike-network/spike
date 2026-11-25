//! Bind local node/tunnel drafts to physical sources and file identities.
//! Cached and running namespaces require a separate complete-source binding.

use super::named_tunnel_editor::{
    NamedTunnelProxyDraft, NamedTunnelSourceDraft, ProxyDraftMutation,
};
use crate::file::management::{ProfileFileFingerprint, fingerprint};
use crate::profile::{self, PolicyFileEdit, ProxyDefinition};
use crate::profile_source_edit::{
    ProfileSourceEditPhase, recheck_targets, verify_profile_source_edit,
};
pub use crate::profile_source_edit::{
    ProfileSourceTarget as NamedTunnelSourceTarget,
    PublishedProfileSource as PublishedNamedTunnelSource,
};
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
    let namespace = super::management::file_editor_namespace_info(profile_path, installed_dir)?;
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
        let dependencies = spike_core::runtime::profile_import::local_profile_dependencies(
            profile_path,
        )
        .map_err(|_| anyhow!("Configuration dependencies are unavailable; reopen the editor"))?;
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

fn plan_named_tunnel_proxy_edit_from_sources(
    draft: BoundNamedTunnelProxyDraft,
    snapshot: NamedTunnelProxySources,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    plan_named_tunnel_proxy_edit_from_sources_with_seed(draft, snapshot, None)
}

pub(crate) fn plan_named_tunnel_proxy_edit_from_sources_with_seed(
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
    let plan = super::named_tunnel_editor::plan_named_tunnel_proxy_edit_with_seed(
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

pub(crate) fn validate_copy_origin(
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

pub(crate) fn local_named_tunnel_copy_seed(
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

pub(crate) fn materialize_copy_fragment(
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

pub(crate) fn validate_copy_namespace(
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

pub(crate) fn append_copy_fragment(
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
