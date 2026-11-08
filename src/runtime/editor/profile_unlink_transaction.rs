//! Cache-only unlink plans and verification around a native file transaction.

use super::profile_section_preview as preview;
use crate::profile::{self, LinkedProfileSection, ParseOptions, PolicyFileEdit, Profile};
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache, remote_include};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[cfg(any(unix, windows))]
#[path = "profile_managed_graph_checkpoint.rs"]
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

#[path = "profile_managed_copy_cache.rs"]
mod managed_cache;
pub use managed_cache::{
    ManagedLinkedCacheReceipt, PreparedManagedLinkedCache, prepare_cached_managed_linked_cache,
};

#[path = "profile_graph_copy.rs"]
mod graph_copy;
pub use graph_copy::{
    CachedProfileGraphCopyPreparation, prepare_cached_linked_graph_copy,
    prepare_cached_profile_graph_copy, verify_cached_profile_graph_copy,
};

#[path = "named_tunnel_copy_save.rs"]
mod named_tunnel_copy_save;
pub use named_tunnel_copy_save::PreparedNamedTunnelCopySave;

#[doc(hidden)]
pub struct CopiedNamedTunnelProxyGraphDraft {
    pub definition: profile::ProxyDefinition,
    pub sources: preview::CachedNamedTunnelProxySources,
    pub graph: CachedNamedTunnelCopyGraphSources,
}

#[doc(hidden)]
pub enum NamedTunnelProxyCopyDraft {
    Inline(Box<super::named_tunnel_proxy_sources::CopiedNamedTunnelProxyDraft>),
    Graph(Box<CopiedNamedTunnelProxyGraphDraft>),
}

/// A joint candidate, not publication approval or an immutable save receipt.
#[doc(hidden)]
pub struct NamedTunnelCopyKeystoreDraftPlan {
    pub plan: super::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan,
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
            let text =
                String::from_utf8(super::profile_import::read_file(&declaration.source.path)?)?;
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
            super::named_tunnel_proxy_sources::prepare_copied_named_tunnel_proxy(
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

#[path = "profile_managed_graph_copy.rs"]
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
    pub root_fingerprint: super::profile_file_management::ProfileFileFingerprint,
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
    root_fingerprint: super::profile_file_management::ProfileFileFingerprint,
}

pub enum CachedProfileSectionUnlinkPreparation {
    Inline(Box<CachedProfileUnlinkPlan>),
    Graph(Box<CachedProfileSectionGraphPreparation>),
}

/// Immutable original-source binding for a named tunnel copy graph. This is
/// not a candidate validation result or permission to publish files.
#[doc(hidden)]
pub struct CachedNamedTunnelCopyGraphSources {
    requested_path: PathBuf,
    cache_dir: PathBuf,
    installed_dir: Option<PathBuf>,
    binding: String,
    cache_generation: PathBuf,
    section: LinkedProfileSection,
    new_name: String,
    sources: Vec<PolicyFileEdit>,
    module_documents: BTreeSet<PathBuf>,
    graph: profile::LinkedSectionGraphPlan,
}

/// Private editor projection of an immutable, not-yet-published copy source.
#[derive(Serialize)]
pub struct NamedTunnelCopyEditorSource {
    pub path: PathBuf,
    pub origin: PathBuf,
    pub module: bool,
    pub local_declarations: usize,
}

impl CachedNamedTunnelCopyGraphSources {
    pub fn graph(&self) -> &profile::LinkedSectionGraphPlan {
        &self.graph
    }

    pub fn source_documents(&self) -> &[PolicyFileEdit] {
        &self.sources
    }

    pub fn namespace_binding(&self) -> &str {
        &self.binding
    }

    pub fn editor_sources(&self) -> Result<Vec<NamedTunnelCopyEditorSource>> {
        std::iter::once((
            &self.graph.root.path,
            &self.graph.root.path,
            &self.graph.root.source,
        ))
        .chain(
            self.graph
                .new_documents
                .iter()
                .map(|document| (&document.path, &document.origin, &document.source)),
        )
        .map(|(path, origin, source)| {
            let physical = profile::parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Copied tunnel editor source is invalid"))?;
            let local_declarations = physical
                .sections_named(&self.section.name)
                .filter(|block| block.arg.as_deref() == Some(&self.new_name))
                .flat_map(|block| &block.entries)
                .filter(|entry| matches!(entry, profile::Entry::KeyValue { .. }))
                .count();
            Ok(NamedTunnelCopyEditorSource {
                path: path.clone(),
                origin: origin.clone(),
                module: self.module_documents.contains(path),
                local_declarations,
            })
        })
        .collect()
    }

    /// Join a bound node draft to this original graph. Only copied tunnel
    /// declarations may change; candidate validation and publication are separate.
    pub async fn plan_node_draft(
        &self,
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<super::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan> {
        ensure!(
            draft.profile_path.canonicalize()? == self.graph.root.path
                && draft.installed_dir == self.installed_dir,
            "Copied node draft belongs to a different configuration environment"
        );
        self.verify_sources().await?;
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &draft.profile_path,
            &draft.proxy_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            draft.mutation.definition(),
            Some(&self.binding),
        )
        .await?;
        ensure!(
            snapshot.sources.binding == draft.expected_binding,
            "Configuration sources changed; reopen the editor"
        );
        ensure!(
            snapshot.sources.section == self.section.name && snapshot.sources.name == self.new_name,
            "Copied node draft does not reference the prepared tunnel"
        );
        let original_name = self
            .section
            .arg
            .as_deref()
            .ok_or_else(|| anyhow!("Copy origin section is unavailable"))?;
        super::named_tunnel_proxy_sources::validate_copy_origin(
            &draft,
            &snapshot.sources,
            original_name,
        )?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        super::named_tunnel_proxy_sources::validate_copy_namespace(
            &snapshot.sources,
            &cached.loaded.profile,
            original_name,
        )?;
        ensure!(
            snapshot
                .sources
                .tunnel_sources
                .iter()
                .any(|source| source.path == self.graph.root.path && !source.read_only),
            "Copy destination is read-only"
        );
        for source in &draft.tunnel_sources {
            ensure!(
                source.path == self.graph.root.path
                    || self
                        .graph
                        .new_documents
                        .iter()
                        .any(|document| document.path == source.path),
                "Tunnel changes must target the prepared copy"
            );
        }
        let graph = profile::LinkedSectionGraphPlan {
            root: self.graph.root.clone(),
            new_documents: self
                .graph
                .new_documents
                .iter()
                .map(|document| profile::PlannedLinkedSectionDocument {
                    origin: document.origin.clone(),
                    path: document.path.clone(),
                    source: document.source.clone(),
                })
                .collect(),
        };
        let mut plan =
            super::named_tunnel_proxy_editor::plan_copied_named_tunnel_graph_edit_with_modules(
                super::named_tunnel_proxy_editor::NamedTunnelProxyDraft {
                    documents: snapshot.sources.documents,
                    proxy_path: snapshot.sources.proxy_path,
                    mutation: draft.mutation,
                    tunnel_sources: draft.tunnel_sources,
                },
                graph,
                &self.module_documents,
            )?;
        let modules: Vec<_> = self
            .graph
            .new_documents
            .iter()
            .filter(|document| {
                document
                    .path
                    .extension()
                    .is_some_and(|extension| extension == "sgmodule")
            })
            .collect();
        if !modules.is_empty() {
            let root = plan
                .edit
                .documents
                .iter_mut()
                .find(|document| document.path == self.graph.root.path)
                .ok_or_else(|| anyhow!("Copied node root is unavailable"))?;
            if !root.source.ends_with('\n') {
                root.source.push('\n');
            }
            root.source.push_str("[Module]\n");
            for module in modules {
                let filename = module
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("Copied module filename is unavailable"))?;
                let name = module
                    .path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("Copied module name is unavailable"))?;
                root.source.push_str(&format!("{name} = {filename}\n"));
            }
        }
        ensure!(
            plan.edit
                .documents
                .iter()
                .all(|document| document.source.len() <= 8 * 1024 * 1024)
                && plan
                    .new_documents
                    .iter()
                    .all(|document| document.source.len() <= 8 * 1024 * 1024)
                && plan
                    .edit
                    .documents
                    .iter()
                    .map(|document| document.source.len())
                    .chain(
                        plan.new_documents
                            .iter()
                            .map(|document| document.source.len())
                    )
                    .sum::<usize>()
                    <= 32 * 1024 * 1024,
            "Copied node candidate exceeds the document size limits"
        );
        self.verify_sources().await?;
        Ok(plan)
    }

    /// Expand a newly planned draft and apply its original and copied module
    /// layers without creating files or activating runtime state.
    pub async fn validate_node_draft(
        &self,
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<super::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan> {
        Ok(self.validate_node_draft_candidate(draft).await?.0)
    }

    /// Compose the retained copy graph and bound Keystore edits before any writes.
    pub async fn plan_node_keystore_draft(
        &self,
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
        keystore: &preview::EditorKeystoreDraft,
    ) -> Result<NamedTunnelCopyKeystoreDraftPlan> {
        ensure!(
            serde_json::to_vec(&draft)?
                .len()
                .saturating_add(serde_json::to_vec(keystore)?.len())
                <= 4 * 1024 * 1024,
            "Editor save draft exceeds the input limit"
        );
        let proxy_path = draft.proxy_path.canonicalize()?;
        let node_name = match &draft.mutation {
            super::named_tunnel_proxy_editor::ProxyDraftMutation::Duplicate { name, .. } => {
                name.clone()
            }
            _ => return Err(anyhow!("Independent copy requires a duplicated node")),
        };
        let check_fields = !self.module_documents.is_empty() && !draft.tunnel_sources.is_empty();
        let mut plan = self.plan_node_draft(draft).await?;
        let sources = preview::EditorTestSources::load(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        let candidate = sources
            .keystore_graph_draft_candidate(
                Some(keystore),
                &plan.edit.documents,
                &plan.new_documents,
            )
            .await?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        check_document_errors(&cached.loaded.profile, &candidate.namespace.profile)?;
        if check_fields {
            crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
                &candidate.namespace.profile,
                &self.new_name,
                false,
            )?;
        }
        let node_document = candidate
            .documents
            .iter()
            .find(|document| document.path == proxy_path)
            .ok_or_else(|| anyhow!("Copied node candidate is missing"))?;
        let node_line = profile::proxy_profile_entries(&node_document.source)
            .map_err(|_| anyhow!("Copied node candidate is invalid"))?
            .into_iter()
            .find(|entry| entry.name == node_name)
            .ok_or_else(|| anyhow!("Copied node candidate row is missing"))?
            .line;
        let shared_references = profile::keystore_reference_changes(
            &cached.loaded.profile,
            &candidate.namespace.profile,
        )
        .map_err(|_| anyhow!("Keystore references cannot be completely inspected"))?
        .into_iter()
        .filter(|reference| {
            !(reference.section == "Proxy"
                && reference.owner_name == node_name
                && reference.line == node_line
                && reference
                    .file
                    .as_ref()
                    .and_then(|path| path.canonicalize().ok())
                    .as_ref()
                    == Some(&proxy_path))
        })
        .collect();
        plan.edit.documents = candidate.documents;
        plan.new_documents = candidate.new_documents;
        self.verify_sources().await?;
        Ok(NamedTunnelCopyKeystoreDraftPlan {
            plan,
            shared_references,
            candidate: candidate.namespace,
        })
    }

    async fn validate_node_draft_candidate(
        &self,
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    ) -> Result<(
        super::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan,
        remote_include::ProfileWithDocuments,
    )> {
        let edits_module_context =
            !self.module_documents.is_empty() && !draft.tunnel_sources.is_empty();
        let plan = self.plan_node_draft(draft).await?;
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        let mut local = HashMap::new();
        let mut remote = HashMap::new();
        for source in &self.sources {
            if remote_cache::looks_like_url(&source.path.to_string_lossy()) {
                remote.insert(
                    source.path.to_string_lossy().into_owned(),
                    profile::RemoteIncludeDocument {
                        source: source.path.clone(),
                        text: source.original.clone(),
                    },
                );
            } else {
                let path = source.path.canonicalize()?;
                let previous = local.insert(path, source.original.clone());
                ensure!(
                    previous.is_none_or(|previous| previous == source.original),
                    "Copied tunnel source aliases changed"
                );
            }
        }
        for document in &plan.edit.documents {
            let current = local
                .get_mut(&document.path)
                .ok_or_else(|| anyhow!("Copied node source is outside the bound namespace"))?;
            ensure!(
                *current == document.original,
                "Copied node original source changed"
            );
            *current = document.source.clone();
        }
        let mut module_sources = BTreeMap::new();
        for document in &plan.new_documents {
            ensure!(
                local
                    .insert(document.path.clone(), document.source.clone())
                    .is_none(),
                "Copied tunnel candidate paths conflict"
            );
            module_sources.insert(document.path.clone(), document.source.clone());
        }
        let parsed = profile::parse_planned_profile(
            &self.graph.root.path,
            &ParseOptions::default(),
            local,
            remote,
        )
        .map_err(|_| anyhow!("Copied node candidate is invalid"))?;
        let candidate = remote_include::apply_planned_modules(
            parsed,
            &self.graph.root.path,
            &ParseOptions::default(),
            self.installed_dir.as_deref(),
            &module_sources,
        )
        .map_err(|_| anyhow!("Copied node module candidate is invalid"))?;
        check_document_errors(&cached.loaded.profile, &candidate)?;
        if edits_module_context {
            crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
                &candidate,
                &self.new_name,
                false,
            )?;
        }
        self.verify_sources().await?;
        Ok((
            plan,
            remote_include::ProfileWithDocuments {
                profile: candidate,
                remote_documents: cached.loaded.remote_documents,
                remote_resources: cached.loaded.remote_resources,
            },
        ))
    }

    pub(crate) async fn editor_draft_namespace(
        &self,
        path: &Path,
        binding: &str,
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
        keystore: Option<&preview::EditorKeystoreDraft>,
    ) -> Result<remote_include::ProfileWithDocuments> {
        ensure!(
            self.binding == binding
                && self.requested_path.canonicalize()? == path.canonicalize()?,
            "Editor copy graph does not match the test source"
        );
        if let Some(keystore) = keystore {
            Ok(self
                .plan_node_keystore_draft(draft, keystore)
                .await?
                .candidate)
        } else {
            Ok(self.validate_node_draft_candidate(draft).await?.1)
        }
    }

    pub(crate) async fn verify_authorization_sources(
        &self,
        path: &Path,
        binding: &str,
        name: &str,
        candidate: &Profile,
    ) -> Result<()> {
        ensure!(
            self.section.name == "Tailscale"
                && self.new_name == name
                && self.binding == binding
                && self.requested_path.canonicalize()? == path.canonicalize()?,
            "Authorization copy graph does not match the source"
        );
        self.verify_sources().await?;
        let owned: BTreeSet<_> = self
            .editor_sources()?
            .into_iter()
            .filter(|source| !source.module)
            .map(|source| source.path)
            .collect();
        let mut found = false;
        for section in candidate
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name))
        {
            found = true;
            ensure!(
                section.file.is_some(),
                "Authorization tunnel has no owned source"
            );
            for origin in section
                .file
                .iter()
                .chain(section.entries.iter().filter_map(|entry| entry.file()))
            {
                ensure!(
                    owned.contains(origin),
                    "Authorization copy source is unrelated"
                );
            }
        }
        ensure!(found, "Authorization tunnel is unavailable");
        self.verify_sources().await
    }

    /// Original inputs and generated destination absence only; not save approval.
    pub async fn verify_sources(&self) -> Result<()> {
        let cached = preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        ensure!(
            cached.root == self.graph.root.path && cached.lease.root == self.cache_generation,
            "Copied tunnel source location or cache generation changed"
        );
        for source in &self.sources {
            let current = if remote_cache::looks_like_url(&source.path.to_string_lossy()) {
                cached
                    .loaded
                    .remote_documents
                    .get(&source.path.to_string_lossy().into_owned())
                    .map(|document| document.text.as_bytes().to_vec())
                    .ok_or_else(|| anyhow!("Copied tunnel remote source is unavailable"))?
            } else {
                super::profile_import::read_file(&source.path)?
            };
            ensure!(
                current == source.original.as_bytes(),
                "Copied tunnel original source changed"
            );
        }
        for document in &self.graph.new_documents {
            ensure!(
                std::fs::symlink_metadata(&document.path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Copied tunnel destination already exists or is unavailable"
            );
        }
        preview::load_cached_sources(
            &self.requested_path,
            &self.cache_dir,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        Ok(())
    }
}

/// Bind local and cached remote originals without fetching or writing. Native
/// node drafts and expanded candidate validation are separate subsequent steps.
#[doc(hidden)]
pub async fn prepare_cached_named_tunnel_copy_graph_sources(
    path: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    section: &LinkedProfileSection,
    new_name: &str,
    expected_binding: Option<&str>,
) -> Result<CachedNamedTunnelCopyGraphSources> {
    preview::validate_editor_section(&section.name, section.arg.as_deref())?;
    ensure!(
        path.is_absolute(),
        "Copied tunnel requires an absolute configuration path"
    );
    let cached =
        preview::load_cached_sources(path, cache_dir, installed_dir, expected_binding).await?;
    validate_unlink_root(&cached.root, cache_dir, &cached.lease.root, installed_dir)?;
    let (original, sources) = include_source_documents(&cached)?;
    let root_source = &sources
        .iter()
        .find(|source| source.path == cached.root)
        .ok_or_else(|| anyhow!("Copied tunnel root source is unavailable"))?
        .original;
    let physical = profile::parse_str(
        root_source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Copied tunnel root source is invalid"))?;
    ensure!(
        !physical
            .meta
            .iter()
            .any(|meta| meta.key == "MANAGED-CONFIG"),
        "Convert the managed configuration before copying a tunnel in place"
    );
    let folder = cached
        .root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let id = format!("{:032x}", rand::random::<u128>());
    let destinations = sources
        .iter()
        .filter(|source| source.path != cached.root)
        .enumerate()
        .map(|(index, source)| {
            (
                source.path.clone(),
                folder.join(format!("spike-tunnel-{id}-{index}.dconf")),
            )
        })
        .collect();
    let mut graph = super::profile_unlink::plan_copied_named_tunnel_graph(
        &cached.root,
        &sources,
        section,
        new_name,
        &destinations,
    )?;
    let mut module_documents = BTreeSet::new();
    if section.name == "WireGuard" {
        let modules = preview::prepare_bound_editor_modules(original, &cached.root, installed_dir)?;
        for (index, declaration) in modules.sources.into_iter().enumerate() {
            let text =
                String::from_utf8(super::profile_import::read_file(&declaration.source.path)?)?;
            let expanded = profile::expand_module_source_arguments(
                &text,
                &declaration.source.path,
                &ParseOptions::default(),
                &declaration.arguments,
            )
            .map_err(|_| anyhow!("Copy module arguments are unavailable"))?;
            let physical = profile::parse_str(
                &expanded,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Copy module source is invalid"))?;
            let loaded = profile::parse_module_source_with_arguments(
                &text,
                &declaration.source.path,
                &ParseOptions::default(),
                &declaration.arguments,
            )
            .map_err(|_| anyhow!("Copy module source is invalid"))?;
            if !physical
                .sections_named(&section.name)
                .any(|block| block.arg == section.arg)
            {
                ensure!(
                    !loaded
                        .sections_named(&section.name)
                        .any(|block| block.arg == section.arg),
                    "Copy module requires a detached named declaration graph"
                );
                continue;
            }
            let destination = folder.join(format!("spike-tunnel-{id}-module-{index}.sgmodule"));
            if physical
                .sections_named(&section.name)
                .filter(|block| block.arg == section.arg)
                .flat_map(|block| &block.entries)
                .any(|entry| matches!(entry, profile::Entry::Include { .. }))
            {
                let mut documents = vec![PolicyFileEdit {
                    path: declaration.source.path.clone(),
                    original: expanded.clone(),
                    source: expanded,
                }];
                for path in loaded
                    .expanded_includes
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                {
                    let original = String::from_utf8(super::profile_import::read_file(&path)?)?;
                    documents.push(PolicyFileEdit {
                        path,
                        source: original.clone(),
                        original,
                    });
                }
                let references = super::profile_unlink::resolve_section_graph_references(
                    &declaration.source.path,
                    &documents,
                    section,
                )?;
                let destinations = documents
                    .iter()
                    .filter(|document| document.path != declaration.source.path)
                    .enumerate()
                    .map(|(dependency, document)| {
                        (
                            document.path.clone(),
                            folder.join(format!(
                                "spike-tunnel-{id}-module-{index}-{dependency}.dconf"
                            )),
                        )
                    })
                    .collect();
                let copied = profile::plan_named_tunnel_module_copy_graph(
                    &declaration.source.path,
                    &destination,
                    section,
                    new_name,
                    &documents,
                    &references,
                    &destinations,
                )
                .map_err(anyhow::Error::msg)?;
                module_documents.extend(copied.iter().map(|document| document.path.clone()));
                graph.new_documents.extend(copied);
                continue;
            }
            let source = profile::copy_wireguard_profile_fragment(
                &expanded,
                section
                    .arg
                    .as_deref()
                    .ok_or_else(|| anyhow!("Copy section name is unavailable"))?,
                new_name,
            )
            .map_err(|_| anyhow!("Copy module requires a detached named declaration graph"))?;
            module_documents.insert(destination.clone());
            graph
                .new_documents
                .push(profile::PlannedLinkedSectionDocument {
                    origin: declaration.source.path,
                    path: destination,
                    source,
                });
        }
    }
    ensure!(
        graph.new_documents.len() < 128
            && graph
                .new_documents
                .iter()
                .all(|document| document.source.len() <= 8 * 1024 * 1024)
            && graph
                .new_documents
                .iter()
                .fold(graph.root.source.len(), |size, document| size
                    .saturating_add(document.source.len()))
                <= 32 * 1024 * 1024,
        "Copied tunnel graph exceeds the document limits"
    );
    let prepared = CachedNamedTunnelCopyGraphSources {
        requested_path: path.into(),
        cache_dir: cache_dir.into(),
        installed_dir: installed_dir.map(Path::to_path_buf),
        binding: cached.binding.clone(),
        cache_generation: cached.lease.root.clone(),
        section: section.clone(),
        new_name: new_name.into(),
        sources,
        module_documents,
        graph,
    };
    prepared.verify_sources().await?;
    Ok(prepared)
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

    pub fn root_fingerprint(&self) -> &super::profile_file_management::ProfileFileFingerprint {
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
        let mut graph = super::profile_unlink::plan_unlinked_section_graph(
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
            document.source = super::profile_unlink::relocate_section_resources(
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
    let root_fingerprint = super::profile_file_management::fingerprint(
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
        super::profile_source_edit::ProfileSourceEditPhase::Original,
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
    phase: super::profile_source_edit::ProfileSourceEditPhase<'_>,
) -> Result<()> {
    use super::profile_source_edit::{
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
    super::profile_source_edit::verify_profile_source_edit(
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
            let actual = super::profile_file_management::fingerprint(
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
    identities: &[super::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, false, false).await
}

/// Accept only a byte-equivalent cache successor. This checks loaded sources,
/// not the active runtime revision or network behavior.
pub async fn verify_section_graph_cache_handoff(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[super::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, false, true).await
}

/// Verify restored source contents and remaining dependencies without deleting
/// files or performing the restore itself.
pub async fn verify_section_graph_restoration(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[super::profile_source_edit::PublishedProfileSource],
) -> Result<serde_json::Value> {
    verify_section_graph_state(prepared, identities, true, true).await
}

async fn verify_section_graph_state(
    prepared: &CachedProfileSectionGraphPreparation,
    identities: &[super::profile_source_edit::PublishedProfileSource],
    restored: bool,
    after_cache_handoff: bool,
) -> Result<serde_json::Value> {
    use super::profile_source_edit::ProfileSourceEditPhase;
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
                    && super::profile_import::read_file(&path)? == document.original.as_bytes(),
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

fn include_conditions_digest(profile: &Profile) -> Result<String> {
    let conditions: Vec<_> = profile
        .include_requirements
        .iter()
        .map(|scope| {
            (
                &scope.requirement,
                &scope.section,
                &scope.section_arg,
                scope.parent,
                scope.entries.len(),
            )
        })
        .collect();
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(
        &conditions,
    )?)))
}

fn restore_section_graph_diagnostic_origins(
    candidate: &mut Profile,
    sources: &[PolicyFileEdit],
    graph: &profile::LinkedSectionGraphPlan,
) -> Result<()> {
    let options = ParseOptions {
        expand_includes: false,
        keep_comments: true,
        ..Default::default()
    };
    let mut origins = BTreeMap::new();
    for document in &graph.new_documents {
        let origin = if remote_cache::looks_like_url(&document.origin.to_string_lossy()) {
            PathBuf::from(remote_cache::display_remote_resource(
                &document.origin.to_string_lossy(),
            ))
        } else {
            document.origin.clone()
        };
        let before = sources
            .iter()
            .find(|source| source.path == document.origin)
            .ok_or_else(|| anyhow!("Section graph diagnostic origin is unavailable"))?;
        let original = profile::parse_str(&before.original, &options)?;
        let copied = profile::parse_str(&document.source, &options)?;
        let blocks: Vec<_> = original
            .sections
            .iter()
            .filter(|block| {
                copied
                    .sections
                    .iter()
                    .any(|copy| copy.name == block.name && copy.arg == block.arg)
            })
            .collect();
        ensure!(
            blocks.len() == copied.sections.len(),
            "Section graph diagnostic blocks changed"
        );
        for (before, after) in blocks.iter().zip(&copied.sections) {
            ensure!(
                before.entries.len() == after.entries.len(),
                "Section graph diagnostic rows changed"
            );
            origins.insert(
                (document.path.clone(), after.line),
                (origin.clone(), before.line),
            );
            for (before, after) in before.entries.iter().zip(&after.entries) {
                origins.insert(
                    (document.path.clone(), after.line()),
                    (origin.clone(), before.line()),
                );
            }
        }
    }
    for block in &mut candidate.sections {
        remap_graph_location(&mut block.file, &mut block.line, &origins);
        for entry in &mut block.entries {
            let (file, line) = match entry {
                profile::Entry::Named { file, line, .. }
                | profile::Entry::List { file, line, .. }
                | profile::Entry::KeyValue { file, line, .. }
                | profile::Entry::Include { file, line, .. }
                | profile::Entry::Comment { file, line, .. } => (file, line),
            };
            remap_graph_location(file, line, &origins);
        }
    }
    Ok(())
}

fn remap_graph_location(
    file: &mut Option<PathBuf>,
    line: &mut usize,
    origins: &BTreeMap<(PathBuf, usize), (PathBuf, usize)>,
) {
    if let Some(path) = file.as_ref()
        && let Some((original, original_line)) = origins.get(&(path.clone(), *line))
    {
        *file = Some(original.clone());
        *line = *original_line;
    }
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
    root_fingerprint: super::profile_file_management::ProfileFileFingerprint,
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
        super::profile_file_management::fingerprint(root, Some(original_source.as_bytes()))?;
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
        super::profile_file_management::fingerprint(root, Some(original_source.as_bytes()))?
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
    let original = String::from_utf8(super::profile_import::read_file(&root)?)?;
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
        super::profile_import::read_file(&root)? == original.as_bytes(),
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
    let source = String::from_utf8(super::profile_import::read_file(&cached.root)?)?;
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
        root_fingerprint: super::profile_file_management::fingerprint(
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
            String::from_utf8(super::profile_import::read_file(&path)?)?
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

fn verify_cache_dependency_successor(
    dependencies: &BTreeMap<PathBuf, Option<String>>,
    previous: &Path,
    current: &Path,
) -> Result<()> {
    if current == previous {
        return Ok(());
    }
    let mut total = 0usize;
    for path in dependencies.keys() {
        let Ok(relative) = path.strip_prefix(previous) else {
            continue;
        };
        let previous = super::profile_import::read_rule_resource_file(path)?;
        let successor = super::profile_import::read_rule_resource_file(&current.join(relative))?;
        total = total
            .saturating_add(previous.len())
            .saturating_add(successor.len());
        ensure!(
            total <= 2 * profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
            "Unlink cache sources exceed the size limit"
        );
        ensure!(
            previous == successor,
            "Cached source contents changed during runtime reload"
        );
    }
    Ok(())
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
        super::profile_file_management::fingerprint(&plan.document.path, None)? == expected,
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
                    && super::profile_import::read_file(&path)? == document.original.as_bytes(),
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

fn dependency_path(path: &Path, generation: &Path) -> PathBuf {
    let value = path.to_string_lossy();
    if let Some(url) = value.strip_prefix("ruleset:") {
        remote_cache::cache_file(generation, "ruleset", url)
    } else if remote_cache::looks_like_url(&value) {
        remote_cache::cache_file(generation, "include", &value)
    } else {
        path.into()
    }
}

fn dependency_fingerprints(paths: &BTreeSet<PathBuf>) -> Result<BTreeMap<PathBuf, Option<String>>> {
    ensure!(
        paths.len() <= 1024,
        "Unlink dependencies exceed the source limit"
    );
    let mut total = 0usize;
    paths
        .iter()
        .map(|path| {
            let value = match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
                Ok(_) => {
                    let bytes = super::profile_import::read_rule_resource_file(path)?;
                    total = total.saturating_add(bytes.len());
                    ensure!(
                        total <= profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
                        "Unlink dependencies exceed the size limit"
                    );
                    Some(preview::fingerprint_bytes(path, &bytes)?)
                }
            };
            Ok((path.clone(), value))
        })
        .collect()
}

fn parse_snapshot(
    root: &Path,
    documents: &[PolicyFileEdit],
    source: &str,
    comments: bool,
) -> Result<Profile> {
    let mut local = HashMap::new();
    let mut remote = HashMap::new();
    for document in documents {
        if remote_cache::looks_like_url(&document.path.to_string_lossy()) {
            remote.insert(
                document.path.to_string_lossy().into_owned(),
                profile::RemoteIncludeDocument {
                    source: document.path.clone(),
                    text: document.original.clone(),
                },
            );
        } else {
            let text = if document.path == root {
                source
            } else {
                &document.original
            };
            let previous = local.insert(document.path.canonicalize()?, text.to_string());
            ensure!(
                previous.is_none_or(|previous| previous == text),
                "Unlink source aliases have inconsistent contents"
            );
        }
    }
    profile::parse_file_with_bound_sources(
        root,
        &ParseOptions {
            keep_comments: comments,
            ..Default::default()
        },
        local,
        remote,
    )
    .map_err(|_| anyhow!("Bound unlink source graph is invalid"))
}

fn original_profile(plan: &CachedProfileUnlinkPlan) -> Result<Profile> {
    parse_snapshot(
        &plan.document.path,
        &plan.source_documents,
        &plan.document.original,
        true,
    )
}

fn candidate_profile(
    root: &Path,
    documents: &[PolicyFileEdit],
    source: &str,
    installed: Option<&Path>,
) -> Result<Profile> {
    let parsed = parse_snapshot(root, documents, source, false)?;
    remote_include::apply_loaded_modules(parsed, root, &ParseOptions::default(), installed, None)
        .map_err(|_| anyhow!("Unlink module namespace is unavailable"))
}

fn validate_unlink_root(
    root: &Path,
    cache_dir: &Path,
    generation: &Path,
    installed_dir: Option<&Path>,
) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(root)?.is_file(),
        "Unlinking requires a regular local configuration"
    );
    for protected in [Some(cache_dir), Some(generation), installed_dir]
        .into_iter()
        .flatten()
    {
        if let Ok(protected) = protected.canonicalize() {
            ensure!(
                !root.starts_with(protected),
                "Cached and installed source documents cannot be unlinked in place"
            );
        }
    }
    Ok(())
}

fn build_source(
    original: &Profile,
    documents: &[PolicyFileEdit],
    section: &LinkedProfileSection,
    root: &Path,
    source: &str,
) -> Result<String> {
    let fragment =
        super::profile_unlink::materialize_unlinked_section(original, documents, section, root)?;
    profile::unlink_materialized_profile_section(source, section, &fragment)
        .map_err(anyhow::Error::msg)
}

fn check_document_errors(original: &Profile, candidate: &Profile) -> Result<()> {
    let original = preview::document_errors(original);
    ensure!(
        preview::document_errors(candidate)
            .iter()
            .all(|error| original.contains(error)),
        "Unlinking introduced invalid configuration declarations"
    );
    Ok(())
}

fn profile_digest(profile: &Profile) -> Result<String> {
    fn strip_origins(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(fields) => {
                fields.remove("file");
                fields.remove("line");
                for value in fields.values_mut() {
                    strip_origins(value);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    strip_origins(value);
                }
            }
            _ => {}
        }
    }
    let mut value = serde_json::to_value(profile)?;
    strip_origins(&mut value);
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
}

fn rule_digest(
    profile: &Profile,
    root: &Path,
    options: &mut profile::ExpandOptions,
    paths: &mut BTreeSet<PathBuf>,
) -> Result<String> {
    let expansion_options = options.clone();
    let mut digest = Sha256::new();
    let mut bytes = 0usize;
    for report in preview::resource_expansions(profile, root, &expansion_options) {
        ensure!(
            !report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == profile::Severity::Error)
                && report
                    .remote_refs
                    .iter()
                    .all(|url| options.remote_texts.contains_key(url)),
            "Unlink rule resources are unavailable or invalid"
        );
        digest.update(report.rules.len().to_le_bytes());
        paths.extend(report.loaded_files);
        for (path, text) in report.loaded_local_texts {
            let actual = super::profile_import::read_rule_resource_file(&path)?;
            ensure!(
                actual == text.as_bytes(),
                "Local rule resource changed during unlinking"
            );
            let previous = options.local_texts.insert(path, text.to_string());
            ensure!(
                previous.is_none_or(|previous| previous == text.as_ref()),
                "Local rule resource changed during unlinking"
            );
        }
        for entry in report.rules {
            let rule = entry.rule;
            let value = serde_json::to_vec(&(
                rule.rtype,
                rule.value,
                rule.policy,
                rule.flags,
                rule.params,
            ))?;
            bytes = bytes.saturating_add(value.len());
            ensure!(
                bytes <= profile::DEFAULT_MAX_EXPANDED_RULE_BYTES,
                "Unlink expanded rules exceed the size limit"
            );
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: PathBuf,
        path: PathBuf,
        upstream: PathBuf,
        cache: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-unlink-transaction-{:x}",
                rand::random::<u64>()
            ));
            std::fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let path = root.join("Linked.conf");
            let upstream = root.join("Original.conf");
            let cache = root.join("cache");
            std::fs::create_dir(&cache).unwrap();
            std::fs::write(
                &path,
                "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
            )
            .unwrap();
            std::fs::write(
                &upstream,
                "[Proxy]\n# source annotation\nOne = direct #!MACOS-ONLY\n",
            )
            .unwrap();
            Self {
                root,
                path,
                upstream,
                cache,
            }
        }
        async fn plan(&self, name: &str) -> CachedProfileUnlinkPlan {
            plan_cached_profile_unlink(
                &self.path,
                &self.cache,
                None,
                &LinkedProfileSection {
                    name: name.into(),
                    arg: None,
                },
                None,
            )
            .await
            .unwrap()
        }
        fn publish(&self, plan: &CachedProfileUnlinkPlan) -> [u64; 2] {
            let temporary = self.root.join("OwnedPublication.conf");
            std::fs::write(&temporary, &plan.document.source).unwrap();
            std::fs::rename(&temporary, &self.path).unwrap();
            super::super::profile_file_management::path_identity(&self.path)
                .unwrap()
                .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn independent_graph_copy_binds_new_root_without_replacing_original() {
        verify_graph_copy(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linked_graph_copy_keeps_selected_proxy_synchronized_and_other_graphs_independent() {
        verify_graph_copy(Some("Proxy")).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linked_graph_copy_preserves_synchronized_general_and_rule_conditions() {
        verify_graph_copy(Some("General")).await;
        verify_graph_copy(Some("Rule")).await;
    }

    #[cfg(unix)]
    async fn verify_graph_copy(synchronized_section: Option<&str>) {
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
        use std::io::Write;
        let fixture = Fixture::new();
        let original = "[General]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Proxy]\r\n#!include Original.conf\r\nTwo = direct\r\n[Rule]\r\n#!include Original.conf //!REQUIREMENT CORE_VERSION<0\r\n";
        let upstream = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nRULE-SET,sub/routes.rules,One\r\nFINAL,One\r\n";
        std::fs::create_dir(fixture.root.join("sub")).unwrap();
        let resource = fixture.root.join("sub/routes.rules");
        let resource_source = "DOMAIN,route.example.test\n";
        std::fs::write(&resource, resource_source).unwrap();
        std::fs::write(&fixture.path, original).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        let target = fixture.root.join("Independent.conf");
        let synchronized = if let Some(name) = synchronized_section {
            vec![LinkedProfileSection {
                name: name.into(),
                arg: None,
            }]
        } else {
            Vec::new()
        };
        let prepared = prepare_cached_linked_graph_copy(
            &fixture.path,
            &target,
            &fixture.cache,
            None,
            &synchronized,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            prepared.creations().len(),
            if synchronized_section.is_some() { 2 } else { 3 }
        );
        assert_eq!(
            prepared.source().contains(&format!(
                "[Proxy]\r\n#!include {}\r\n",
                fixture.path.file_name().unwrap().to_str().unwrap()
            )),
            synchronized_section == Some("Proxy")
        );
        if synchronized_section != Some("General") {
            assert!(prepared.source().contains("#!MACOS-ONLY\r\n"));
        }
        if synchronized_section != Some("Rule") {
            assert!(
                prepared
                    .source()
                    .contains("//!REQUIREMENT CORE_VERSION<0\r\n")
            );
        }
        assert_eq!(prepared.target(), target);
        assert!(!target.exists());
        assert!(
            prepared
                .creations()
                .iter()
                .all(|document| !document.path.exists())
        );
        let mut receipts = Vec::new();
        for (path, source) in prepared
            .creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .chain(std::iter::once((prepared.target(), prepared.source())))
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap();
            file.write_all(source.as_bytes()).unwrap();
            receipts.push(PublishedProfileSource {
                path: path.into(),
                identity: super::super::profile_file_management::file_identity(&file)
                    .unwrap()
                    .unwrap(),
            });
        }
        assert!(
            verify_cached_profile_graph_copy(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
            )
            .await
            .is_err()
        );
        let binding = verify_cached_profile_graph_copy(
            &prepared,
            ProfileSourceEditPhase::Published(&receipts),
        )
        .await
        .unwrap();
        assert!(!binding.is_empty());
        std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
        assert!(
            verify_cached_profile_graph_copy(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts)
            )
            .await
            .is_err()
        );
        std::fs::write(&resource, resource_source).unwrap();
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        std::fs::write(
            &fixture.upstream,
            upstream
                .replace("One = direct", "One = reject")
                .replace("loglevel = info", "loglevel = warning")
                .replace("FINAL,One", "FINAL,DIRECT"),
        )
        .unwrap();
        let parsed = profile::parse_file(&target, &ParseOptions::default()).unwrap();
        let proxy = parsed
            .sections
            .iter()
            .find(|section| section.name == "Proxy")
            .unwrap();
        let expected = if synchronized_section == Some("Proxy") {
            "reject"
        } else {
            "direct"
        };
        assert!(
            matches!(&proxy.entries[0], profile::Entry::Named { body, .. } if body == expected)
        );
        let general = parsed
            .sections
            .iter()
            .find(|section| section.name == "General")
            .unwrap();
        let expected = if synchronized_section == Some("General") {
            "warning"
        } else {
            "info"
        };
        assert!(
            matches!(&general.entries[0], profile::Entry::KeyValue { value, .. } if value == expected)
        );
        let rules = parsed
            .sections
            .iter()
            .find(|section| section.name == "Rule")
            .unwrap();
        let expected = if synchronized_section == Some("Rule") {
            "FINAL,DIRECT"
        } else {
            "FINAL,One"
        };
        assert!(
            matches!(rules.entries.last().unwrap(), profile::Entry::List { value, .. } if value == expected)
        );
        assert!(
            verify_cached_profile_graph_copy(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts)
            )
            .await
            .is_err()
        );
        std::fs::write(&fixture.upstream, upstream).unwrap();
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .unwrap();
        let owned = fixture.root.join("OwnedCopy.conf");
        std::fs::rename(&target, &owned).unwrap();
        std::fs::write(&target, prepared.source()).unwrap();
        assert!(
            verify_cached_profile_graph_copy(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts)
            )
            .await
            .is_err()
        );
        std::fs::remove_file(&target).unwrap();
        std::fs::rename(owned, &target).unwrap();
        assert!(
            verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Restored(&[]))
                .await
                .is_err()
        );
        for receipt in &receipts {
            std::fs::remove_file(&receipt.path).unwrap();
        }
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Restored(&[]))
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        std::fs::write(&target, "keep").unwrap();
        assert!(
            prepare_cached_profile_graph_copy(&fixture.path, &target, &fixture.cache, None, None)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn section_graph_composition_validates_shared_sources_resources_and_publication() {
        let fixture = Fixture::new();
        let sub = fixture.root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let shared = sub.join("Shared.dconf");
        let leaf = sub.join("Leaf.dconf");
        let resource = sub.join("routes.rules");
        let source = "[General]\r\n#!include sub/Shared.dconf #!MACOS-ONLY\r\n[Proxy]\r\n#!include sub/Shared.dconf\r\n[Rule]\r\n#!include sub/Shared.dconf //!REQUIREMENT CORE_VERSION<0\r\n";
        let shared_source = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\n#!include Leaf.dconf #!IOS-ONLY\r\n";
        let leaf_source = "[Rule]\r\nRULE-SET,routes.rules,DIRECT\r\nFINAL,One\r\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&shared, shared_source).unwrap();
        std::fs::write(&leaf, leaf_source).unwrap();
        std::fs::write(&resource, "DOMAIN,route.example.test\n").unwrap();
        let sections = [
            LinkedProfileSection {
                name: "General".into(),
                arg: None,
            },
            LinkedProfileSection {
                name: "Rule".into(),
                arg: None,
            },
        ];
        let prepared = prepare_cached_profile_sections_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &sections,
            None,
        )
        .await
        .unwrap();
        assert_eq!(prepared.graph.new_documents.len(), 3);
        assert!(
            prepared
                .graph
                .root
                .source
                .contains("[Proxy]\r\n#!include sub/Shared.dconf\r\n")
        );
        assert!(prepared.graph.root.source.contains("#!MACOS-ONLY\r\n"));
        assert!(
            prepared
                .graph
                .root
                .source
                .contains("//!REQUIREMENT CORE_VERSION<0\r\n")
        );
        assert!(
            prepared
                .graph
                .new_documents
                .iter()
                .any(|document| document.source.contains("RULE-SET,sub/routes.rules,DIRECT"))
        );
        assert!(
            prepared
                .graph
                .new_documents
                .iter()
                .any(|document| document.source.contains("#!IOS-ONLY\r\n"))
        );
        assert!(
            prepared
                .graph
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        verify_cached_profile_section_graph(&prepared)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), shared_source);
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        assert!(
            prepare_cached_profile_sections_graph(&fixture.path, &fixture.cache, None, &[], None)
                .await
                .is_err()
        );
        assert!(
            prepare_cached_profile_sections_graph(
                &fixture.path,
                &fixture.cache,
                None,
                &[sections[0].clone(), sections[0].clone()],
                None
            )
            .await
            .is_err()
        );
        let receipts = publish_section_graph(&fixture, &prepared);
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .unwrap();
        std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
        assert!(
            verify_section_graph_publication(&prepared, &receipts)
                .await
                .is_err()
        );
        std::fs::write(&resource, "DOMAIN,route.example.test\n").unwrap();
        let restored = fixture.root.join("GraphRestoration.conf");
        std::fs::write(&restored, source).unwrap();
        std::fs::rename(restored, &fixture.path).unwrap();
        let restored = [super::super::profile_source_edit::PublishedProfileSource {
            path: fixture.path.clone(),
            identity: super::super::profile_file_management::path_identity(&fixture.path)
                .unwrap()
                .unwrap(),
        }];
        assert!(
            verify_section_graph_restoration(&prepared, &restored)
                .await
                .is_err()
        );
        for document in &prepared.graph.new_documents {
            std::fs::remove_file(&document.path).unwrap();
        }
        assert_eq!(
            verify_section_graph_restoration(&prepared, &restored)
                .await
                .unwrap()["valid"],
            true
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    }

    #[cfg(unix)]
    fn publish_section_graph(
        fixture: &Fixture,
        prepared: &CachedProfileSectionGraphPreparation,
    ) -> Vec<super::super::profile_source_edit::PublishedProfileSource> {
        use super::super::profile_source_edit::PublishedProfileSource;
        use std::io::Write;
        let mut receipts = Vec::new();
        for document in &prepared.graph.new_documents {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&document.path)
                .unwrap();
            file.write_all(document.source.as_bytes()).unwrap();
            receipts.push(PublishedProfileSource {
                path: document.path.clone(),
                identity: super::super::profile_file_management::file_identity(&file)
                    .unwrap()
                    .unwrap(),
            });
        }
        let temporary = fixture.root.join("GraphPublication.conf");
        std::fs::write(&temporary, &prepared.graph.root.source).unwrap();
        std::fs::rename(temporary, &fixture.path).unwrap();
        receipts.insert(
            0,
            PublishedProfileSource {
                path: fixture.path.clone(),
                identity: super::super::profile_file_management::path_identity(&fixture.path)
                    .unwrap()
                    .unwrap(),
            },
        );
        receipts
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn section_graph_files_require_all_publication_identities_and_original_absence() {
        use super::super::profile_source_edit::ProfileSourceEditPhase;
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.upstream,
            "[Proxy]\n#!include Leaf.conf #!MACOS-ONLY\n",
        )
        .unwrap();
        std::fs::write(fixture.root.join("Leaf.conf"), "[Proxy]\nOne = direct\n").unwrap();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        assert_eq!(prepared.graph.new_documents.len(), 2);
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).unwrap();
        let copy = &prepared.graph.new_documents[0];
        std::fs::write(&copy.path, "").unwrap();
        assert!(verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).is_err());
        std::fs::remove_file(&copy.path).unwrap();
        let receipts = publish_section_graph(&fixture, &prepared);
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .unwrap();
        assert!(verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).is_err());
        assert_eq!(
            verify_section_graph_publication(&prepared, &receipts)
                .await
                .unwrap()["valid"],
            true
        );
        assert!(
            verify_section_graph_files(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts[1..])
            )
            .is_err()
        );
        assert!(
            verify_section_graph_files(
                &prepared,
                ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
            )
            .is_err()
        );
        std::fs::write(&copy.path, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
                .is_err()
        );
        std::fs::write(&copy.path, &copy.source).unwrap();
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .unwrap();
        let foreign = fixture.root.join("Replacement.dconf");
        std::fs::write(&foreign, &copy.source).unwrap();
        std::fs::rename(&foreign, &copy.path).unwrap();
        assert!(
            verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            prepared
                .sources
                .iter()
                .find(|source| source.path == fixture.upstream)
                .unwrap()
                .original
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn section_graph_files_verify_restore_and_do_not_remove_remaining_copies() {
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
        let fixture = Fixture::new();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        let receipts = publish_section_graph(&fixture, &prepared);
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .unwrap();
        let restored = fixture.root.join("GraphRestoration.conf");
        std::fs::write(&restored, &prepared.graph.root.original).unwrap();
        std::fs::rename(restored, &fixture.path).unwrap();
        let restored = [PublishedProfileSource {
            path: fixture.path.clone(),
            identity: super::super::profile_file_management::path_identity(&fixture.path)
                .unwrap()
                .unwrap(),
        }];
        assert!(
            verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored))
                .is_err()
        );
        for document in &prepared.graph.new_documents {
            assert!(document.path.exists());
            std::fs::remove_file(&document.path).unwrap();
        }
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored)).unwrap();
        assert_eq!(
            verify_section_graph_restoration(&prepared, &restored)
                .await
                .unwrap()["valid"],
            true
        );
        assert!(
            verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&receipts))
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&fixture.path).unwrap(),
            prepared.graph.root.original
        );
        let copy = &prepared.graph.new_documents[0];
        std::fs::write(&copy.path, "mock replacement").unwrap();
        assert!(
            verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored))
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&copy.path).unwrap(),
            "mock replacement"
        );
    }

    #[tokio::test]
    async fn section_graph_preparation_preserves_unlink_editing_boundaries() {
        let fixture = Fixture::new();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let before = std::fs::read(&fixture.path).unwrap();
        for (cache, installed) in [
            (&fixture.root, None),
            (&fixture.cache, Some(fixture.root.as_path())),
        ] {
            let error = prepare_cached_profile_section_graph(
                &fixture.path,
                cache,
                installed,
                &section,
                None,
            )
            .await
            .err()
            .expect("protected root accepted");
            assert!(
                error.to_string().contains("cannot be unlinked in place"),
                "{error}"
            );
        }
        let invalid = LinkedProfileSection {
            name: "InvalidSection".into(),
            arg: None,
        };
        assert!(
            prepare_cached_profile_section_graph(
                &fixture.path,
                &fixture.cache,
                None,
                &invalid,
                None
            )
            .await
            .is_err()
        );
        let managed = format!(
            "#!MANAGED-CONFIG https://profiles.example.test/managed\n{}",
            String::from_utf8(before.clone()).unwrap()
        );
        std::fs::write(&fixture.path, &managed).unwrap();
        let error = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .err()
        .expect("managed root accepted");
        assert!(
            error
                .to_string()
                .contains("Convert the managed configuration"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), managed);
        std::fs::write(&fixture.path, "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n").unwrap();
        let error = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .err()
        .expect("already local section accepted");
        assert!(
            error.to_string().contains("no longer synchronized"),
            "{error}"
        );
        assert!(!std::fs::read_dir(&fixture.root).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "dconf")
        }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn section_graph_publication_keeps_guards_on_detached_original_sources() {
        let fixture = Fixture::new();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        let receipts = publish_section_graph(&fixture, &prepared);
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .unwrap();
        std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
        verify_section_graph_files(
            &prepared,
            super::super::profile_source_edit::ProfileSourceEditPhase::Published(&receipts),
        )
        .unwrap();
        let error = verify_section_graph_publication(&prepared, &receipts)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("original dependencies changed"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn section_graph_publication_verifies_retained_remote_sources_and_cache_handoff() {
        let fixture = Fixture::new();
        let url = "https://sources.example.test/managed?token=mock-secret";
        let source = format!("[Proxy]\n#!include {url} #!MACOS-ONLY\n[Rule]\n#!include {url}\n");
        let body = "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
        std::fs::write(&fixture.path, &source).unwrap();
        let cached = remote_cache::cache_file(&fixture.cache, "include", url);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, body).unwrap();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        assert!(
            prepared
                .graph
                .root
                .source
                .contains(&format!("[Rule]\n#!include {url}\n"))
        );
        let receipts = publish_section_graph(&fixture, &prepared);
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .unwrap();
        let next =
            crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
                .await
                .unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        assert!(
            verify_section_graph_publication(&prepared, &receipts)
                .await
                .is_err()
        );
        verify_section_graph_cache_handoff(&prepared, &receipts)
            .await
            .unwrap();
        let successor = remote_cache::cache_file(next.directory(), "include", url);
        // Generations can share hardlinks; cache updates replace the entry.
        let replacement = fixture.root.join("CacheReplacement.tmp");
        std::fs::write(&replacement, format!("{body}# changed cache source\n")).unwrap();
        std::fs::rename(replacement, &successor).unwrap();
        let error = verify_section_graph_cache_handoff(&prepared, &receipts)
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("mock-secret"));
        assert_eq!(std::fs::read_to_string(&cached).unwrap(), body);
    }

    #[tokio::test]
    async fn section_graph_preparation_applies_modules_without_copying_overlays() {
        let fixture = Fixture::new();
        let modules = fixture.root.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = debug\n",
            )
            .unwrap();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &section,
            None,
        )
        .await
        .unwrap();
        let graph = prepared.graph();
        assert!(!graph.root.source.contains("loglevel"));
        assert!(
            graph
                .new_documents
                .iter()
                .all(|document| !document.source.contains("loglevel"))
        );
        let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
        sources.extend(
            graph
                .new_documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone())),
        );
        let parsed = profile::parse_planned_profile(
            &fixture.path,
            &ParseOptions::default(),
            sources,
            HashMap::new(),
        )
        .unwrap();
        let candidate = remote_include::apply_loaded_modules(
            parsed,
            &fixture.path,
            &ParseOptions::default(),
            Some(&modules),
            None,
        )
        .unwrap();
        assert!(
            profile::profile_section_view_source(&candidate, "General", None, None)
                .unwrap()
                .contains("debug")
        );
        assert_eq!(
            prepared.preview.candidate_digest,
            profile_digest(&candidate).unwrap()
        );
        verify_cached_profile_section_graph(&prepared)
            .await
            .unwrap();
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = warning\n",
            )
            .unwrap();
        assert!(
            verify_cached_profile_section_graph(&prepared)
                .await
                .is_err()
        );
        assert!(
            prepared
                .graph()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
    }

    #[tokio::test]
    async fn section_graph_preparation_rejects_resource_relocation_shadowed_by_a_module() {
        let fixture = Fixture::new();
        let nested = fixture.root.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        let source =
            "[Proxy]\nOne = direct\n[Rule]\n#!include Nested/Child.conf #!MACOS-ONLY\nFINAL,One\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(
            nested.join("Child.conf"),
            "[Rule]\nRULE-SET,rules.list,One\n",
        )
        .unwrap();
        std::fs::write(nested.join("rules.list"), "DOMAIN,original.example.test\n").unwrap();
        let modules = fixture.root.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[Ruleset Nested/rules.list]\nDOMAIN,other.example.test\n",
            )
            .unwrap();
        let section = LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        };
        let error = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &section,
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("expanded rule resources"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert!(!std::fs::read_dir(&fixture.root).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "dconf")
        }));
    }

    #[tokio::test]
    async fn section_graph_preparation_relocates_rule_host_and_named_resources() {
        let fixture = Fixture::new();
        let nested = fixture.root.join("Nested Folder");
        std::fs::create_dir(&nested).unwrap();
        let child = nested.join("Child.conf");
        let leaf = nested.join("Leaf.conf");
        let source = "[Proxy]\nOne = direct\n[Rule]\n#!include Nested Folder/Child.conf,Nested Folder/Child.conf #!MACOS-ONLY\nRULE-SET,Inline,One\nFINAL,One\n[Host]\n#!include Nested Folder/Child.conf\n[Ruleset Inline]\n#!include Nested Folder/Child.conf\n";
        let child_source = "[Rule]\n#!include Leaf.conf //!REQUIREMENT CORE_VERSION<0\nRULE-SET,rules.list,One #!IOS-ONLY # keep rule\n[Host]\nDOMAIN-SET:domains.list = server:127.0.0.1 # keep host\n[Ruleset Inline]\nRULE-SET,rules.list # keep member\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&child, child_source).unwrap();
        std::fs::write(&leaf, "[Rule]\nDOMAIN,leaf.example.test,One\n").unwrap();
        std::fs::write(nested.join("rules.list"), "DOMAIN,nested.example.test\n").unwrap();
        std::fs::write(nested.join("domains.list"), "nested.example.test\n").unwrap();
        std::fs::write(
            fixture.root.join("rules.list"),
            "DOMAIN,wrong.example.test\n",
        )
        .unwrap();
        std::fs::write(fixture.root.join("domains.list"), "wrong.example.test\n").unwrap();
        let original = profile::parse_file(&fixture.path, &ParseOptions::default()).unwrap();
        let rule_signature = |profile: &Profile| {
            let report = profile::expand_profile_rules(
                profile,
                &profile::ExpandOptions {
                    base_dir: fixture.root.clone(),
                    ..Default::default()
                },
            );
            assert!(
                !report
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.severity == profile::Severity::Error)
            );
            report
                .rules
                .into_iter()
                .map(|entry| {
                    (
                        entry.rule.rtype,
                        entry.rule.value,
                        entry.rule.policy,
                        entry.rule.flags,
                    )
                })
                .collect::<Vec<_>>()
        };
        for (name, arg) in [("Rule", None), ("Host", None), ("Ruleset", Some("Inline"))] {
            let section = LinkedProfileSection {
                name: name.into(),
                arg: arg.map(str::to_string),
            };
            let prepared = prepare_cached_profile_section_graph(
                &fixture.path,
                &fixture.cache,
                None,
                &section,
                None,
            )
            .await
            .unwrap();
            let graph = prepared.graph();
            let copied = graph
                .new_documents
                .iter()
                .find(|document| document.origin == child)
                .unwrap();
            assert!(copied.source.contains(if name == "Host" {
                "Nested Folder/domains.list"
            } else {
                "Nested Folder/rules.list"
            }));
            assert!(copied.source.contains(if name == "Host" {
                "# keep host"
            } else if name == "Ruleset" {
                "# keep member"
            } else {
                "#!IOS-ONLY # keep rule"
            }));
            if name == "Rule" {
                assert!(copied.source.contains("//!REQUIREMENT CORE_VERSION<0"));
            }
            let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
            sources.extend(
                graph
                    .new_documents
                    .iter()
                    .map(|document| (document.path.clone(), document.source.clone())),
            );
            let candidate = profile::parse_planned_profile(
                &fixture.path,
                &ParseOptions::default(),
                sources,
                HashMap::new(),
            )
            .unwrap();
            assert_eq!(rule_signature(&original), rule_signature(&candidate));
            if name == "Host" {
                let view =
                    profile::profile_section_view_source(&candidate, "Host", None, None).unwrap();
                let entries = profile::host_profile_entries(&view).unwrap();
                let (_, reference) =
                    profile::host_set_reference(&entries[0].definition.name).unwrap();
                assert_eq!(
                    profile::resolve_ruleset_local_path(
                        &fixture.root,
                        Some(&copied.path),
                        reference
                    ),
                    nested.join("domains.list")
                );
            }
            verify_cached_profile_section_graph_sources(&prepared)
                .await
                .unwrap();
            assert!(
                graph
                    .new_documents
                    .iter()
                    .all(|document| !document.path.exists())
            );
            verify_cached_profile_section_graph(&prepared)
                .await
                .unwrap();
            if name == "Ruleset" {
                std::fs::write(
                    nested.join("rules.list"),
                    "DOMAIN,nested.example.test\n# changed resource\n",
                )
                .unwrap();
                assert!(
                    verify_cached_profile_section_graph(&prepared)
                        .await
                        .is_err()
                );
            }
        }
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
    }

    #[tokio::test]
    async fn named_tunnel_copy_graph_validates_base_edits_in_module_context() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        let fixture = Fixture::new();
        let module = fixture.root.join("Overrides.sgmodule");
        let source = "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\n#!include Original.conf\n[Module]\nOverrides = Overrides.sgmodule\n[Rule]\nFINAL,DIRECT\n";
        let key = "01".repeat(32);
        let upstream = format!(
            "[WireGuard Original]\nprivate-key = {key}\nself-ip = 192.0.2.2\ndns-server = 192.0.2.1\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n"
        );
        let module_source = "[WireGuard Original]\nmtu = %APPEND% 1300\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, &upstream).unwrap();
        std::fs::write(&module, module_source).unwrap();
        let cached = preview::load_cached_sources(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
            &cached.loaded.profile,
            "Original",
            true,
        )
        .unwrap();
        let definition =
            profile::parse_proxy_definition("wireguard,section-name=Independent").unwrap();
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            &definition,
            None,
        )
        .await
        .unwrap();
        let prepared = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "WireGuard".into(),
                arg: Some("Original".into()),
            },
            "Independent",
            Some(&snapshot.namespace_binding),
        )
        .await
        .unwrap();
        let baseline = prepared
            .graph
            .new_documents
            .iter()
            .find(|document| document.origin == fixture.upstream)
            .unwrap();
        assert!(!prepared.module_documents.contains(&baseline.path));
        let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
        let draft = || BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Copy".into(),
                definition: definition.clone(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: baseline.path.clone(),
                section: "WireGuard".into(),
                name: "Independent".into(),
                changes: vec![profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: String::new(),
                    value: Some("1400".into()),
                }],
                blocks: vec![],
                declarations: vec![],
            }],
            acknowledge_shared_references: false,
        };
        let mut unedited = draft();
        unedited.tunnel_sources.clear();
        prepared.validate_node_draft(unedited).await.unwrap();
        prepared.plan_node_draft(draft()).await.unwrap();
        assert!(
            prepared
                .validate_node_draft(draft())
                .await
                .is_err_and(|error| error.to_string() == "Invalid WireGuard mtu field")
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        assert_eq!(std::fs::read_to_string(&module).unwrap(), module_source);
        assert!(
            prepared
                .graph
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
    }

    #[tokio::test]
    async fn named_tunnel_copy_keystore_composes_virtual_sources_and_rebased_renames() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        use preview::{EditorKeystoreDraft, EditorKeystoreDraftSource, EditorKeystoreDraftStep};
        for (section, protocol, module) in [
            ("Tailscale", "tailscale", false),
            ("WireGuard", "wireguard", false),
            ("WireGuard", "wireguard", true),
        ] {
            for separate_keys in [false, true] {
                let fixture = Fixture::new();
                let key_file = if separate_keys {
                    fixture.root.join("Keys.conf")
                } else {
                    fixture.path.clone()
                };
                let key_text = "[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
                let keys = if separate_keys {
                    "[Keystore]\n#!include Keys.conf\n"
                } else {
                    key_text
                };
                let tunnel = if module {
                    "mtu = 1280\n[Module]\nOverlay = Overlay.sgmodule\n"
                } else {
                    "#!include Original.conf //!REQUIREMENT CORE_VERSION<0\n"
                };
                let source = format!(
                    "[Proxy]\nOriginal = {protocol},section-name=Original\nShared = https,tls.example.test,443,client-cert=CA\n[{section} Original]\n{tunnel}{keys}[Rule]\nFINAL,DIRECT\n"
                );
                std::fs::write(&fixture.path, &source).unwrap();
                if separate_keys {
                    std::fs::write(&key_file, key_text).unwrap();
                }
                let upstream = format!(
                    "[{section} Original]\nmtu = {}\n",
                    if module { 1300 } else { 1280 }
                );
                std::fs::write(&fixture.upstream, &upstream).unwrap();
                if module {
                    std::fs::write(
                        fixture.root.join("Overlay.sgmodule"),
                        "[WireGuard Original]\n#!include Original.conf #!IOS-ONLY\n",
                    )
                    .unwrap();
                }
                let entry = profile::proxy_profile_entries(&source).unwrap().remove(0);
                let prepared = prepare_copied_named_tunnel_proxy_graph(
                    &fixture.path,
                    &fixture.path,
                    &fixture.cache,
                    None,
                    entry.definition.clone().unwrap(),
                )
                .await
                .unwrap();
                let graph = std::sync::Arc::new(prepared.graph);
                let leaf = graph
                    .graph
                    .new_documents
                    .iter()
                    .find(|document| document.origin == fixture.upstream)
                    .unwrap();
                let original_key_source = std::fs::read_to_string(&key_file).unwrap();
                let key = profile::keystore_profile_entries(&original_key_source)
                    .unwrap()
                    .remove(0);
                let update = profile::KeystoreProfileMutation::Update {
                    line: key.line,
                    expected_raw_line: key.raw_line,
                    definition: profile::parse_keystore_definition(
                        "type=p12,base64=bW9jaw==,password=mock-next",
                    )
                    .unwrap(),
                };
                let staged =
                    profile::edit_keystore_profile_entry(&original_key_source, &update).unwrap();
                let renamed = profile::keystore_profile_entries(&staged)
                    .unwrap()
                    .remove(0);
                let mut keystore = EditorKeystoreDraft {
                    expected_binding: prepared.sources.namespace_binding.clone(),
                    sources: vec![EditorKeystoreDraftSource {
                        path: key_file.clone(),
                        original: original_key_source.clone(),
                        mutations: vec![update],
                    }],
                    steps: vec![EditorKeystoreDraftStep::Rename {
                        path: key_file.clone(),
                        line: renamed.line,
                        expected_raw_line: renamed.raw_line,
                        name: "NewCA".into(),
                    }],
                };
                let copied_name = prepared.sources.sources.name.clone();
                let draft = || BoundNamedTunnelProxyDraft {
                    profile_path: fixture.path.clone(),
                    proxy_path: fixture.path.clone(),
                    installed_dir: None,
                    expected_binding: prepared.sources.sources.binding.clone(),
                    mutation: ProxyDraftMutation::Duplicate {
                        line: entry.line,
                        expected_raw_line: entry.raw_line.clone(),
                        name: "Copy".into(),
                        definition: prepared.definition.clone(),
                    },
                    tunnel_sources: vec![NamedTunnelSourceDraft {
                        path: leaf.path.clone(),
                        section: section.into(),
                        name: copied_name.clone(),
                        changes: vec![profile::ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: if module { "1300" } else { "1280" }.into(),
                            value: Some("1400".into()),
                        }],
                        declarations: vec![],
                        blocks: vec![],
                    }],
                    acknowledge_shared_references: false,
                };
                let combined = graph
                    .plan_node_keystore_draft(draft(), &keystore)
                    .await
                    .unwrap();
                assert_eq!(combined.shared_references.len(), 1);
                assert_eq!(combined.shared_references[0].owner_name, "Shared");
                assert_eq!(combined.shared_references[0].item_name, "NewCA");
                let root = combined
                    .plan
                    .edit
                    .documents
                    .iter()
                    .find(|document| document.path == fixture.path)
                    .unwrap();
                assert!(root.source.contains("client-cert=NewCA"));
                let keys = combined
                    .plan
                    .edit
                    .documents
                    .iter()
                    .find(|document| document.path == key_file)
                    .unwrap();
                let key = profile::keystore_profile_entries(&keys.source)
                    .unwrap()
                    .remove(0);
                assert_eq!(key.name, "NewCA");
                assert!(key.body.contains("password=mock-next"));
                let texts: BTreeMap<_, _> = combined
                    .plan
                    .edit
                    .documents
                    .iter()
                    .map(|document| (document.path.clone(), document.source.clone()))
                    .chain(
                        combined
                            .plan
                            .new_documents
                            .iter()
                            .map(|document| (document.path.clone(), document.source.clone())),
                    )
                    .collect();
                let parsed = profile::parse_planned_profile(
                    &fixture.path,
                    &ParseOptions::default(),
                    texts.clone().into_iter().collect(),
                    HashMap::new(),
                )
                .unwrap();
                let candidate = remote_include::apply_planned_modules(
                    parsed,
                    &fixture.path,
                    &ParseOptions::default(),
                    None,
                    &texts,
                )
                .unwrap();
                let mtu = |name: &str| {
                    candidate
                        .sections_named(section)
                        .filter(|block| block.arg.as_deref() == Some(name))
                        .flat_map(|block| &block.entries)
                        .filter_map(|entry| match entry {
                            profile::Entry::KeyValue { key, value, .. } if key == "mtu" => {
                                Some(value.as_str())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                };
                assert_eq!(mtu("Original"), [if module { "1300" } else { "1280" }]);
                assert_eq!(mtu(&copied_name), ["1400"]);
                let scopes = |name: &str| {
                    candidate
                        .include_requirements
                        .iter()
                        .filter(|scope| {
                            scope.section == section && scope.section_arg.as_deref() == Some(name)
                        })
                        .map(|scope| scope.requirement.clone())
                        .collect::<Vec<_>>()
                };
                assert_eq!(scopes("Original"), scopes(&copied_name));
                assert_eq!(scopes(&copied_name).len(), 1);
                assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
                assert_eq!(
                    std::fs::read_to_string(&key_file).unwrap(),
                    original_key_source
                );
                assert_eq!(
                    std::fs::read_to_string(&fixture.upstream).unwrap(),
                    upstream
                );
                assert!(
                    combined
                        .plan
                        .new_documents
                        .iter()
                        .all(|document| !document.path.exists())
                );
                keystore.expected_binding = "stale".into();
                assert!(
                    graph
                        .plan_node_keystore_draft(draft(), &keystore)
                        .await
                        .is_err()
                );
                keystore.expected_binding = prepared.sources.namespace_binding.clone();
                let occupied = &combined.plan.new_documents[0].path;
                std::fs::write(occupied, "# foreign\n").unwrap();
                assert!(
                    graph
                        .plan_node_keystore_draft(draft(), &keystore)
                        .await
                        .is_err()
                );
                assert_eq!(std::fs::read_to_string(occupied).unwrap(), "# foreign\n");
                std::fs::remove_file(occupied).unwrap();
                assert!(
                    graph
                        .clone()
                        .prepare_node_keystore_save(draft(), &keystore, false)
                        .await
                        .is_err()
                );
                let frozen = graph
                    .clone()
                    .prepare_node_keystore_save(draft(), &keystore, true)
                    .await
                    .unwrap();
                assert_eq!(frozen.shared_references().len(), 1);
                assert_eq!(
                    profile_digest(frozen.candidate_profile()).unwrap(),
                    profile_digest(&candidate).unwrap(),
                );
                assert_eq!(
                    include_conditions_digest(frozen.candidate_profile()).unwrap(),
                    include_conditions_digest(&candidate).unwrap(),
                );
                #[cfg(unix)]
                {
                    use super::super::profile_source_edit::{
                        ProfileSourceEditPhase, PublishedProfileSource,
                    };
                    let _root_handle = std::fs::File::open(&fixture.path).unwrap();
                    let _key_handle = std::fs::File::open(&key_file).unwrap();
                    let receipt = |path: &Path| PublishedProfileSource {
                        path: path.into(),
                        identity: super::super::profile_file_management::fingerprint(path, None)
                            .unwrap()
                            .identity
                            .unwrap(),
                    };
                    let mut published = Vec::new();
                    for document in &frozen.plan().new_documents {
                        std::fs::write(&document.path, &document.source).unwrap();
                        published.push(receipt(&document.path));
                    }
                    for document in &frozen.plan().edit.documents {
                        if document.original != document.source {
                            std::fs::write(&document.path, &document.source).unwrap();
                            published.push(receipt(&document.path));
                        }
                    }
                    let incomplete: Vec<_> = published
                        .iter()
                        .filter(|item| item.path != key_file)
                        .map(|item| PublishedProfileSource {
                            path: item.path.clone(),
                            identity: item.identity,
                        })
                        .collect();
                    assert!(
                        frozen
                            .verify_loaded(ProfileSourceEditPhase::Published(&incomplete), false)
                            .await
                            .is_err()
                    );
                    frozen
                        .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
                        .await
                        .unwrap();
                    let mut restored = Vec::new();
                    for document in &frozen.plan().edit.documents {
                        if document.original != document.source {
                            let replacement = document.path.with_extension("restored");
                            std::fs::write(&replacement, &document.original).unwrap();
                            std::fs::rename(replacement, &document.path).unwrap();
                            restored.push(receipt(&document.path));
                        }
                    }
                    assert!(
                        frozen
                            .verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                            .await
                            .is_err()
                    );
                    for document in &frozen.plan().new_documents {
                        std::fs::remove_file(&document.path).unwrap();
                    }
                    frozen
                        .verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                        .await
                        .unwrap();
                    let (snapshot, fresh) = frozen
                        .rebind_after_rollback(
                            &restored,
                            &fixture.path,
                            &prepared.definition,
                            false,
                        )
                        .await
                        .unwrap();
                    let mut retry = draft();
                    retry.expected_binding = snapshot.sources.binding;
                    keystore.expected_binding = snapshot.namespace_binding;
                    let retried = std::sync::Arc::new(fresh)
                        .prepare_node_keystore_save(retry, &keystore, true)
                        .await
                        .unwrap();
                    assert_eq!(
                        retried
                            .plan()
                            .new_documents
                            .iter()
                            .map(|document| &document.path)
                            .collect::<Vec<_>>(),
                        frozen
                            .plan()
                            .new_documents
                            .iter()
                            .map(|document| &document.path)
                            .collect::<Vec<_>>()
                    );
                    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
                    assert_eq!(
                        std::fs::read_to_string(&key_file).unwrap(),
                        original_key_source
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn named_tunnel_copy_keystore_rejects_managed_key_sources() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        let fixture = Fixture::new();
        let key_file = fixture.root.join("Keys.conf");
        let source = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Original.conf #!IOS-ONLY\n[Keystore]\n#!include Keys.conf\n";
        let key_text = "#!MANAGED-CONFIG https://profiles.example.test/keys\n[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, "[Tailscale Original]\nmtu = 1280\n").unwrap();
        std::fs::write(&key_file, key_text).unwrap();
        let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
        let prepared = prepare_copied_named_tunnel_proxy_graph(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            entry.definition.unwrap(),
        )
        .await
        .unwrap();
        let key = profile::keystore_profile_entries(key_text)
            .unwrap()
            .remove(0);
        let keystore = preview::EditorKeystoreDraft {
            expected_binding: prepared.sources.namespace_binding,
            sources: vec![preview::EditorKeystoreDraftSource {
                path: key_file.clone(),
                original: key_text.into(),
                mutations: vec![profile::KeystoreProfileMutation::Update {
                    line: key.line,
                    expected_raw_line: key.raw_line,
                    definition: profile::parse_keystore_definition(
                        "type=p12,base64=bW9jaw==,password=mock-next",
                    )
                    .unwrap(),
                }],
            }],
            steps: vec![],
        };
        let draft = BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: prepared.sources.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition: prepared.definition,
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        };
        let error = prepared
            .graph
            .plan_node_keystore_draft(draft, &keystore)
            .await
            .err()
            .unwrap();
        assert!(!error.to_string().contains("mock-next"));
        assert_eq!(std::fs::read_to_string(&key_file).unwrap(), key_text);
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert!(
            prepared
                .graph
                .graph
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
    }

    #[tokio::test]
    async fn named_tunnel_copy_graph_preserves_module_layers() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        for (inline, nested) in [(false, false), (false, true), (true, false), (true, true)] {
            let fixture = Fixture::new();
            let module_folder = fixture.root.join("Modules");
            std::fs::create_dir(&module_folder).unwrap();
            let module = module_folder.join("Overrides.sgmodule");
            let child = module_folder.join("child.conf");
            let leaf = module_folder.join("leaf.conf");
            let source = if inline {
                "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\nmtu = 1280\ndns-server = 192.0.2.1\n[Module]\nOverrides = Modules/Overrides.sgmodule,mtu=1300\n[Rule]\nFINAL,DIRECT\n"
            } else {
                "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\n#!include Original.conf\n[Module]\nOverrides = Modules/Overrides.sgmodule,mtu=1300\n[Rule]\nFINAL,DIRECT\n"
            };
            let upstream = "[WireGuard Original]\nmtu = 1280\ndns-server = 192.0.2.1\n";
            let module_source = if nested {
                "#!arguments=mtu=1290\n[WireGuard Original]\nmtu = %mtu% #!MACOS-ONLY\n#!include child.conf #!IOS-ONLY\n"
            } else {
                "#!arguments=mtu=1290\n[WireGuard Original]\nmtu = %mtu% #!MACOS-ONLY\ndns-server = %APPEND% 192.0.2.2\ndns-server = %INSERT% 192.0.2.3\n"
            };
            let child_source = "[WireGuard Original]\ndns-server = %APPEND% 192.0.2.2\n#!include leaf.conf #!TVOS-ONLY\n";
            let leaf_source = "[WireGuard Original]\ndns-server = %INSERT% 192.0.2.3\n";
            std::fs::write(&fixture.path, source).unwrap();
            std::fs::write(&fixture.upstream, upstream).unwrap();
            std::fs::write(&module, module_source).unwrap();
            if nested {
                std::fs::write(&child, child_source).unwrap();
                std::fs::write(&leaf, leaf_source).unwrap();
            }
            let definition =
                profile::parse_proxy_definition("wireguard,section-name=Independent").unwrap();
            let snapshot = preview::read_cached_named_tunnel_proxy_sources(
                &fixture.path,
                &fixture.path,
                &fixture.cache,
                None,
                &definition,
                None,
            )
            .await
            .unwrap();
            let prepared = prepare_cached_named_tunnel_copy_graph_sources(
                &fixture.path,
                &fixture.cache,
                None,
                &LinkedProfileSection {
                    name: "WireGuard".into(),
                    arg: Some("Original".into()),
                },
                "Independent",
                Some(&snapshot.namespace_binding),
            )
            .await
            .unwrap();
            let prepared = std::sync::Arc::new(prepared);
            assert_eq!(
                prepared.graph.new_documents.len(),
                (if nested { 4 } else { 2 }) - usize::from(inline)
            );
            let copied_module = prepared
                .graph
                .new_documents
                .iter()
                .find(|document| {
                    document
                        .path
                        .extension()
                        .is_some_and(|extension| extension == "sgmodule")
                })
                .unwrap();
            assert_eq!(copied_module.path.extension().unwrap(), "sgmodule");
            let combined = prepared
                .graph
                .new_documents
                .iter()
                .map(|document| document.source.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(combined.contains("%APPEND%"));
            assert!(combined.contains("%INSERT%"));
            assert!(copied_module.source.contains("mtu = 1300"));
            assert!(copied_module.source.contains("#!MACOS-ONLY"));
            let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
            let allocated = prepare_copied_named_tunnel_proxy_graph(
                &fixture.path,
                &fixture.path,
                &fixture.cache,
                None,
                entry.definition.clone().unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(allocated.sources.sources.name, "WireGuard");
            let editor_sources = allocated.graph.editor_sources().unwrap();
            assert_eq!(
                editor_sources.len(),
                (if nested { 5 } else { 3 }) - usize::from(inline)
            );
            assert_eq!(
                editor_sources.iter().filter(|source| source.module).count(),
                if nested { 3 } else { 1 }
            );
            assert!(editor_sources.iter().any(|source| source.module
                && source.local_declarations > 0
                && source.origin == module));
            assert_eq!(
                allocated.graph.namespace_binding(),
                allocated.sources.namespace_binding
            );
            let allocated_plan = allocated
                .graph
                .validate_node_draft(BoundNamedTunnelProxyDraft {
                    profile_path: fixture.path.clone(),
                    proxy_path: fixture.path.clone(),
                    installed_dir: None,
                    expected_binding: allocated.sources.sources.binding,
                    mutation: ProxyDraftMutation::Duplicate {
                        line: entry.line,
                        expected_raw_line: entry.raw_line.clone(),
                        name: "Allocated Copy".into(),
                        definition: allocated.definition,
                    },
                    tunnel_sources: vec![],
                    acknowledge_shared_references: false,
                })
                .await
                .unwrap();
            assert_eq!(allocated_plan.edit.name, "WireGuard");
            assert_eq!(
                allocated_plan.new_documents.len(),
                (if nested { 4 } else { 2 }) - usize::from(inline)
            );
            assert!(
                allocated_plan
                    .new_documents
                    .iter()
                    .all(|document| !document.path.exists())
            );
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
            let draft = || BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: snapshot.sources.binding.clone(),
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    name: "Copy".into(),
                    definition: definition.clone(),
                },
                tunnel_sources: vec![],
                acknowledge_shared_references: false,
            };
            let plan = prepared.validate_node_draft(draft()).await.unwrap();
            let expand =
                |plan: &super::super::named_tunnel_proxy_editor::NamedTunnelProxyGraphEditPlan| {
                    let local = plan
                        .edit
                        .documents
                        .iter()
                        .map(|document| (document.path.clone(), document.source.clone()))
                        .chain(
                            plan.new_documents
                                .iter()
                                .map(|document| (document.path.clone(), document.source.clone())),
                        )
                        .collect();
                    let overrides = plan
                        .new_documents
                        .iter()
                        .map(|document| (document.path.clone(), document.source.clone()))
                        .collect();
                    let parsed = profile::parse_planned_profile(
                        &fixture.path,
                        &ParseOptions::default(),
                        local,
                        HashMap::new(),
                    )
                    .unwrap();
                    remote_include::apply_planned_modules(
                        parsed,
                        &fixture.path,
                        &ParseOptions::default(),
                        None,
                        &overrides,
                    )
                    .unwrap()
                };
            let candidate = expand(&plan);
            let values = |candidate: &Profile, name| {
                candidate
                    .sections_named("WireGuard")
                    .find(|section| section.arg.as_deref() == Some(name))
                    .unwrap()
                    .entries
                    .iter()
                    .filter_map(|entry| match entry {
                        profile::Entry::KeyValue {
                            key,
                            value,
                            requirement,
                            ..
                        } => Some((key.clone(), value.clone(), requirement.clone())),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                values(&candidate, "Original"),
                values(&candidate, "Independent")
            );
            let declaration_draft =
                |document: &profile::PlannedLinkedSectionDocument, key: &str, value: &str| {
                    let physical = profile::parse_str(
                        &document.source,
                        &ParseOptions {
                            expand_includes: false,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    let line = physical
                        .sections
                        .iter()
                        .flat_map(|section| &section.entries)
                        .find_map(|entry| match entry {
                            profile::Entry::KeyValue {
                                key: field, line, ..
                            } if field == key => Some(*line),
                            _ => None,
                        })
                        .unwrap();
                    let mut edited_draft = draft();
                    edited_draft.tunnel_sources.push(NamedTunnelSourceDraft {
                        path: document.path.clone(),
                        section: "WireGuard".into(),
                        name: "Independent".into(),
                        changes: vec![],
                        blocks: vec![],
                        declarations: vec![profile::ProfileEntryValueChange {
                            line,
                            expected_raw_line: document
                                .source
                                .split_inclusive('\n')
                                .nth(line - 1)
                                .unwrap()
                                .into(),
                            value: value.into(),
                        }],
                    });
                    edited_draft
                };
            let edited = expand(
                &prepared
                    .validate_node_draft(declaration_draft(copied_module, "mtu", "1400"))
                    .await
                    .unwrap(),
            );
            assert_eq!(values(&candidate, "Original"), values(&edited, "Original"));
            assert!(
                values(&edited, "Independent")
                    .iter()
                    .any(|(key, value, _)| key == "mtu" && value == "1400")
            );
            assert!(
                prepared
                    .plan_node_draft(declaration_draft(copied_module, "mtu", "%APPEND% 1400"))
                    .await
                    .is_ok()
            );
            assert!(
                prepared
                    .validate_node_draft(declaration_draft(copied_module, "mtu", "%APPEND% 1400"))
                    .await
                    .is_err_and(|error| error.to_string() == "Invalid WireGuard mtu field")
            );
            let baseline = prepared
                .graph
                .new_documents
                .iter()
                .find(|document| document.origin == fixture.upstream);
            assert_eq!(baseline.is_none(), inline);
            if let Some(baseline) = baseline {
                assert!(
                    prepared
                        .plan_node_draft(declaration_draft(baseline, "mtu", "%APPEND% 1400"))
                        .await
                        .is_err()
                );
            }
            if nested {
                let copied_leaf = prepared
                    .graph
                    .new_documents
                    .iter()
                    .find(|document| document.origin == leaf)
                    .unwrap();
                let edited = expand(
                    &prepared
                        .validate_node_draft(declaration_draft(
                            copied_leaf,
                            "dns-server",
                            "%INSERT% 192.0.2.4",
                        ))
                        .await
                        .unwrap(),
                );
                assert_eq!(values(&candidate, "Original"), values(&edited, "Original"));
                assert!(
                    values(&edited, "Independent")
                        .iter()
                        .any(|(key, value, _)| key == "dns-server"
                            && value.contains("192.0.2.4")
                            && !value.contains("192.0.2.3"))
                );
                assert!(
                    prepared
                        .validate_node_draft(declaration_draft(
                            copied_leaf,
                            "dns-server",
                            "%INSERT% mock-secret"
                        ))
                        .await
                        .is_err_and(|error| !error.to_string().contains("mock-secret"))
                );
                let scopes = |name| {
                    candidate
                        .include_requirements
                        .iter()
                        .filter(|scope| scope.section_arg.as_deref() == Some(name))
                        .map(|scope| {
                            (
                                scope.requirement.clone(),
                                scope.parent.map(|parent| {
                                    candidate.include_requirements[parent].requirement.clone()
                                }),
                            )
                        })
                        .collect::<Vec<_>>()
                };
                assert_eq!(scopes("Original"), scopes("Independent"));
                assert_eq!(scopes("Independent").len(), 2);
                assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
                assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
                std::fs::write(&leaf, leaf_source.replace("192.0.2.3", "192.0.2.4")).unwrap();
                assert!(prepared.verify_sources().await.is_err());
                std::fs::write(&leaf, leaf_source).unwrap();
                prepared.verify_sources().await.unwrap();
            }
            assert!(
                values(&candidate, "Independent")
                    .iter()
                    .any(|(key, value, _)| key == "mtu" && value == "1300")
            );
            assert!(
                values(&candidate, "Independent")
                    .iter()
                    .any(|(key, value, _)| key == "dns-server"
                        && value.contains("192.0.2.1")
                        && value.contains("192.0.2.2"))
            );
            assert!(!copied_module.path.exists());
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
            assert_eq!(std::fs::read_to_string(&module).unwrap(), module_source);
            #[cfg(unix)]
            {
                use super::super::profile_source_edit::{
                    ProfileSourceEditPhase, PublishedProfileSource,
                };
                let save = prepared.clone().prepare_node_save(draft()).await.unwrap();
                let receipt = |path: &Path| PublishedProfileSource {
                    path: path.into(),
                    identity: super::super::profile_file_management::fingerprint(path, None)
                        .unwrap()
                        .identity
                        .unwrap(),
                };
                let mut published = Vec::new();
                for document in &save.plan().new_documents {
                    std::fs::write(&document.path, &document.source).unwrap();
                    published.push(receipt(&document.path));
                }
                for document in &save.plan().edit.documents {
                    if document.original != document.source {
                        std::fs::write(&document.path, &document.source).unwrap();
                        published.push(receipt(&document.path));
                    }
                }
                save.verify_loaded(ProfileSourceEditPhase::Published(&published), false)
                    .await
                    .unwrap();
                let mut restored = Vec::new();
                for document in &save.plan().edit.documents {
                    if document.original != document.source {
                        std::fs::write(&document.path, &document.original).unwrap();
                        restored.push(receipt(&document.path));
                    }
                }
                for document in &save.plan().new_documents {
                    std::fs::remove_file(&document.path).unwrap();
                }
                save.verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                    .await
                    .unwrap();
                let (snapshot, fresh) = save
                    .rebind_after_rollback(&restored, &fixture.path, &definition, false)
                    .await
                    .unwrap();
                let mut retry = draft();
                retry.expected_binding = snapshot.sources.binding;
                let retried = std::sync::Arc::new(fresh)
                    .prepare_node_save(retry)
                    .await
                    .unwrap();
                assert_eq!(
                    retried
                        .plan()
                        .new_documents
                        .iter()
                        .map(|document| &document.path)
                        .collect::<Vec<_>>(),
                    save.plan()
                        .new_documents
                        .iter()
                        .map(|document| &document.path)
                        .collect::<Vec<_>>()
                );
            }
            std::fs::write(&module, module_source.replace("1290", "1400")).unwrap();
            assert!(prepared.verify_sources().await.is_err());
        }
    }

    #[tokio::test]
    async fn named_tunnel_copy_graph_joins_bound_node_drafts_in_separate_sources() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        let fixture = Fixture::new();
        let source = "[Proxy]\n#!include Original.conf\n[Tailscale Original]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
        let upstream = "[Proxy]\nExample = tailscale,section-name=Original\n[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        let entry = profile::proxy_profile_entries(upstream).unwrap().remove(0);
        let definition =
            profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &fixture.path,
            &fixture.upstream,
            &fixture.cache,
            None,
            &definition,
            None,
        )
        .await
        .unwrap();
        let prepared = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "Tailscale".into(),
                arg: Some("Original".into()),
            },
            "Independent",
            Some(&snapshot.namespace_binding),
        )
        .await
        .unwrap();
        let destination = prepared.graph().new_documents[0].path.clone();
        let draft = || BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.upstream.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Copy".into(),
                definition: definition.clone(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: destination.clone(),
                section: "Tailscale".into(),
                name: "Independent".into(),
                changes: vec![],
                blocks: vec![],
                declarations: vec![profile::ProfileEntryValueChange {
                    line: 2,
                    expected_raw_line: "mtu = 1280 #!IOS-ONLY\n".into(),
                    value: "1300".into(),
                }],
            }],
            acknowledge_shared_references: false,
        };
        let plan = prepared.validate_node_draft(draft()).await.unwrap();
        assert_eq!(plan.new_documents.len(), 1);
        assert_eq!(plan.new_documents[0].path, destination);
        assert_eq!(
            plan.new_documents[0].source,
            "[Tailscale Independent]\nmtu = 1300 #!IOS-ONLY\n"
        );
        let proxy = plan
            .edit
            .documents
            .iter()
            .find(|document| document.path == fixture.upstream)
            .unwrap();
        assert_eq!(proxy.original, upstream);
        assert!(
            proxy
                .source
                .contains("Example = tailscale,section-name=Original")
        );
        let copied_node = profile::proxy_profile_entries(&proxy.source)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "Copy")
            .unwrap()
            .definition
            .unwrap();
        assert!(copied_node.protocol.eq_ignore_ascii_case("tailscale"));
        assert_eq!(
            profile::proxy_editor_presentation(&copied_node)
                .unwrap()
                .effective_section_name
                .as_deref(),
            Some("Independent")
        );
        assert!(
            proxy
                .source
                .ends_with("[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n")
        );
        let sources = plan
            .edit
            .documents
            .iter()
            .map(|document| (document.path.clone(), document.source.clone()))
            .chain(
                plan.new_documents
                    .iter()
                    .map(|document| (document.path.clone(), document.source.clone())),
            )
            .collect();
        let candidate = profile::parse_planned_profile(
            &fixture.path,
            &ParseOptions::default(),
            sources,
            HashMap::new(),
        )
        .unwrap();
        let values = |name| {
            candidate
                .sections_named("Tailscale")
                .find(|section| section.arg.as_deref() == Some(name))
                .unwrap()
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    profile::Entry::KeyValue { key, value, .. } if key == "mtu" => {
                        Some(value.as_str())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(values("Original"), ["1280"]);
        assert_eq!(values("Independent"), ["1300"]);
        let mut stale = draft();
        stale.expected_binding = "stale".into();
        assert!(prepared.plan_node_draft(stale).await.is_err());
        let mut wrong_origin = draft();
        wrong_origin.mutation = ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: "Copy".into(),
            definition: profile::parse_proxy_definition("tailscale,section-name=Original").unwrap(),
        };
        wrong_origin.tunnel_sources.clear();
        assert!(prepared.plan_node_draft(wrong_origin).await.is_err());
        let mut modifies_original = draft();
        modifies_original.tunnel_sources[0].path = fixture.upstream.clone();
        assert!(prepared.plan_node_draft(modifies_original).await.is_err());
        std::fs::write(&fixture.upstream, upstream.replace("Example", "Changed")).unwrap();
        assert!(prepared.plan_node_draft(draft()).await.is_err());
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn named_tunnel_copy_save_checks_publication_and_restoration() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        use super::super::profile_file_management::fingerprint;
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};

        let fixture = Fixture::new();
        let extra = fixture.root.join("Rules.conf");
        let leaf = fixture.root.join("Leaf.conf");
        let source = "[Proxy]\nExample = tailscale,section-name=Original\n[Tailscale Original]\n#!include Original.conf\n[Host]\n#!include https://sources.example.test/hosts\n[Rule]\n#!include Rules.conf\n";
        let upstream = "[Tailscale Original]\n#!include Leaf.conf\n";
        let leaf_source = "[Tailscale Original]\nmtu = 1280\n";
        let rules = "[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        std::fs::write(&leaf, leaf_source).unwrap();
        std::fs::write(&extra, rules).unwrap();
        let cached_host = remote_cache::cache_file(
            &fixture.cache,
            "include",
            "https://sources.example.test/hosts",
        );
        std::fs::create_dir_all(cached_host.parent().unwrap()).unwrap();
        let host_source = "[Host]\napi.example.test = 192.0.2.10\n";
        std::fs::write(&cached_host, host_source).unwrap();
        let definition =
            profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            &definition,
            None,
        )
        .await
        .unwrap();
        let sources = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "Tailscale".into(),
                arg: Some("Original".into()),
            },
            "Independent",
            Some(&snapshot.namespace_binding),
        )
        .await
        .unwrap();
        let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
        let prepared = std::sync::Arc::new(sources)
            .prepare_node_save(BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: snapshot.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition,
                },
                tunnel_sources: vec![],
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        prepared
            .verify(ProfileSourceEditPhase::Original)
            .await
            .unwrap();
        assert_eq!(prepared.plan().new_documents.len(), 2);
        prepared
            .verify_loaded(ProfileSourceEditPhase::Original, false)
            .await
            .unwrap();
        assert!(
            prepared
                .verify_loaded(ProfileSourceEditPhase::Original, true)
                .await
                .is_err()
        );
        let receipt = |path: &Path| PublishedProfileSource {
            path: path.into(),
            identity: fingerprint(path, None).unwrap().identity.unwrap(),
        };
        let mut published = Vec::new();
        for document in &prepared.plan().edit.documents {
            if document.original != document.source {
                let temporary = document.path.with_extension("replacement");
                std::fs::write(&temporary, &document.source).unwrap();
                std::fs::rename(&temporary, &document.path).unwrap();
                published.push(receipt(&document.path));
            }
        }
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Published(&published))
                .await
                .is_err()
        );
        for document in &prepared.plan().new_documents {
            std::fs::write(&document.path, &document.source).unwrap();
            published.push(receipt(&document.path));
        }
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .unwrap();
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Original)
                .await
                .is_err()
        );
        let mut duplicate = published
            .iter()
            .map(|file| PublishedProfileSource {
                path: file.path.clone(),
                identity: file.identity,
            })
            .collect::<Vec<_>>();
        duplicate.push(receipt(&published[0].path));
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Published(&duplicate))
                .await
                .is_err()
        );
        std::fs::write(&extra, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Published(&published))
                .await
                .is_err()
        );
        std::fs::write(&extra, rules).unwrap();
        // Restoring bytes on a foreign inode does not restore the bound dependency.
        let expected_dependency = std::fs::read_to_string(&extra).unwrap();
        let foreign = fixture.root.join("Foreign.conf");
        std::fs::write(&foreign, &expected_dependency).unwrap();
        std::fs::rename(&extra, fixture.root.join("SavedRules.conf")).unwrap();
        std::fs::rename(&foreign, &extra).unwrap();
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Published(&published))
                .await
                .is_err()
        );
        std::fs::remove_file(&extra).unwrap();
        std::fs::rename(fixture.root.join("SavedRules.conf"), &extra).unwrap();
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .unwrap();
        let created = &prepared.plan().new_documents[0];
        let foreign = fixture.root.join("Foreign.dconf");
        std::fs::write(&foreign, &created.source).unwrap();
        std::fs::rename(&created.path, fixture.root.join("Saved.dconf")).unwrap();
        std::fs::rename(&foreign, &created.path).unwrap();
        assert!(
            prepared
                .verify(ProfileSourceEditPhase::Published(&published))
                .await
                .is_err()
        );
        std::fs::remove_file(&created.path).unwrap();
        std::fs::rename(fixture.root.join("Saved.dconf"), &created.path).unwrap();
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .unwrap();
        let mut restored = Vec::new();
        prepared
            .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
            .await
            .unwrap();
        let next =
            crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
                .await
                .unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        assert!(
            prepared
                .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
                .await
                .is_err()
        );
        prepared
            .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
            .await
            .unwrap();
        let successor_host = remote_cache::cache_file(
            next.directory(),
            "include",
            "https://sources.example.test/hosts",
        );
        std::fs::write(
            &successor_host,
            host_source.replace("192.0.2.10", "192.0.2.11"),
        )
        .unwrap();
        assert!(
            prepared
                .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
                .await
                .is_err()
        );
        std::fs::write(&successor_host, host_source).unwrap();
        prepared
            .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
            .await
            .unwrap();
        for document in &prepared.plan().edit.documents {
            if document.original != document.source {
                let temporary = document.path.with_extension("restore");
                std::fs::write(&temporary, &document.original).unwrap();
                std::fs::rename(&temporary, &document.path).unwrap();
                restored.push(receipt(&document.path));
            }
        }
        assert!(
            prepared
                .verify_loaded(ProfileSourceEditPhase::Restored(&restored), true)
                .await
                .is_err()
        );
        for document in &prepared.plan().new_documents {
            std::fs::remove_file(&document.path).unwrap();
        }
        prepared
            .verify_loaded(ProfileSourceEditPhase::Restored(&restored), true)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        let definition =
            profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
        assert!(
            prepared
                .rebind_after_rollback(&restored, &fixture.path, &definition, false)
                .await
                .is_err()
        );
        let (snapshot, fresh) = prepared
            .rebind_after_rollback(&restored, &fixture.path, &definition, true)
            .await
            .unwrap();
        let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
        let retried = std::sync::Arc::new(fresh)
            .prepare_node_save(BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: snapshot.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition,
                },
                tunnel_sources: vec![],
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        assert_eq!(
            retried
                .plan()
                .new_documents
                .iter()
                .map(|document| &document.path)
                .collect::<Vec<_>>(),
            prepared
                .plan()
                .new_documents
                .iter()
                .map(|document| &document.path)
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn named_tunnel_copy_graph_sources_bind_unselected_inputs_and_new_destinations() {
        for changed in ["tunnel", "unselected", "destination", "managed"] {
            let fixture = Fixture::new();
            let extra = fixture.root.join("Extra.conf");
            let source = "[Tailscale Original]\n#!include Original.conf #!MACOS-ONLY\n[Host]\n#!include Extra.conf\n[Rule]\nFINAL,DIRECT\n";
            let upstream = "[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n";
            std::fs::write(&fixture.path, source).unwrap();
            std::fs::write(&fixture.upstream, upstream).unwrap();
            std::fs::write(&extra, "[Host]\nmock.example.test = 192.0.2.1\n").unwrap();
            let section = LinkedProfileSection {
                name: "Tailscale".into(),
                arg: Some("Original".into()),
            };
            let prepared = prepare_cached_named_tunnel_copy_graph_sources(
                &fixture.path,
                &fixture.cache,
                None,
                &section,
                "Independent",
                None,
            )
            .await
            .unwrap();
            prepared.verify_sources().await.unwrap();
            assert_eq!(prepared.graph().new_documents.len(), 1);
            assert_eq!(prepared.source_documents().len(), 3);
            assert_eq!(prepared.graph().root.original, source);
            assert!(prepared.graph().root.source.starts_with(source));
            assert!(
                prepared
                    .graph()
                    .root
                    .source
                    .contains("[Tailscale Independent]")
            );
            let destination = &prepared.graph().new_documents[0].path;
            assert_eq!(destination.parent(), fixture.path.parent());
            assert_eq!(destination.extension().unwrap(), "dconf");
            assert!(!destination.exists());
            assert!(
                prepare_cached_named_tunnel_copy_graph_sources(
                    &fixture.path,
                    &fixture.cache,
                    None,
                    &section,
                    "Independent",
                    Some("stale"),
                )
                .await
                .is_err()
            );
            match changed {
                "tunnel" => {
                    std::fs::write(&fixture.upstream, upstream.replace("1280", "1300")).unwrap()
                }
                "unselected" => {
                    std::fs::write(&extra, "[Host]\nmock.example.test = 192.0.2.2\n").unwrap()
                }
                "destination" => std::fs::write(destination, "# foreign contents\n").unwrap(),
                "managed" => std::fs::write(
                    &fixture.path,
                    format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}"),
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(prepared.verify_sources().await.is_err());
            if changed == "managed" {
                assert!(
                    prepare_cached_named_tunnel_copy_graph_sources(
                        &fixture.path,
                        &fixture.cache,
                        None,
                        &section,
                        "Independent",
                        None,
                    )
                    .await
                    .is_err()
                );
            } else {
                assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
            }
            if changed == "destination" {
                assert_eq!(
                    std::fs::read_to_string(destination).unwrap(),
                    "# foreign contents\n"
                );
            } else {
                assert!(!destination.exists());
            }
        }
    }

    #[tokio::test]
    async fn named_tunnel_copy_save_retains_offline_remote_namespace() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        let fixture = Fixture::new();
        let url = "https://sources.example.test/tunnels/child";
        let text = format!(
            "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include {url} #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.path, &text).unwrap();
        let cached = remote_cache::cache_file(&fixture.cache, "include", url);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        let remote = "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n";
        std::fs::write(&cached, remote).unwrap();
        let entry = profile::proxy_profile_entries(&text).unwrap().remove(0);
        let prepared = prepare_copied_named_tunnel_proxy_graph(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            entry.definition.unwrap(),
        )
        .await
        .unwrap();
        let definition = prepared.definition.clone();
        let save = std::sync::Arc::new(prepared.graph)
            .prepare_node_save(BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition,
                },
                tunnel_sources: Vec::new(),
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        let namespace = save.candidate_namespace();
        assert_eq!(namespace.remote_documents.len(), 1);
        assert_eq!(namespace.remote_documents[url].text.as_ref(), remote);
        assert!(
            namespace
                .remote_resources
                .iter()
                .any(|resource| resource.url == url)
        );
        assert_eq!(namespace.profile.sections_named("Tailscale").count(), 2);
        assert!(
            save.plan()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), text);
        assert_eq!(std::fs::read_to_string(cached).unwrap(), remote);
    }

    #[tokio::test]
    async fn named_tunnel_copy_graph_sources_bind_offline_remote_cache_generation() {
        let fixture = Fixture::new();
        let child_url = "https://sources.example.test/tunnels/child";
        let leaf_url = "https://sources.example.test/tunnels/leaf";
        let source = format!(
            "[Tailscale Original]\n#!include {child_url} #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.path, &source).unwrap();
        let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
        let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
        std::fs::create_dir_all(child.parent().unwrap()).unwrap();
        std::fs::write(
            &child,
            "[Tailscale Original]\n#!REQUIREMENT CORE_VERSION<0 #!include leaf\n",
        )
        .unwrap();
        let leaf_source = "[Tailscale Original]\nmtu = 1280\n";
        std::fs::write(&leaf, leaf_source).unwrap();
        let section = LinkedProfileSection {
            name: "Tailscale".into(),
            arg: Some("Original".into()),
        };
        let prepared = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            "Independent",
            None,
        )
        .await
        .unwrap();
        assert_eq!(prepared.graph().new_documents.len(), 2);
        prepared.verify_sources().await.unwrap();
        std::fs::write(&leaf, leaf_source.replace("1280", "1300")).unwrap();
        assert!(prepared.verify_sources().await.is_err());
        std::fs::write(&leaf, leaf_source).unwrap();
        prepared.verify_sources().await.unwrap();
        let next =
            crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
                .await
                .unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        assert!(prepared.verify_sources().await.is_err());
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert!(
            prepared
                .graph()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
    }

    #[tokio::test]
    async fn section_graph_preparation_binds_conditional_local_sources_without_publication() {
        let fixture = Fixture::new();
        let nested = fixture.root.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        let leaf = nested.join("Leaf.conf");
        let source =
            "[Proxy]\n#!include Original.conf,Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
        let upstream = "[Proxy]\n#!include Nested/Leaf.conf //!REQUIREMENT CORE_VERSION<0\n[Host]\n#!include Missing.conf\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        let graph = prepared.graph();
        assert_eq!(graph.new_documents.len(), 2);
        let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
        for document in &graph.new_documents {
            assert_eq!(document.path.extension().unwrap(), "dconf");
            assert!(!document.path.exists());
            assert_eq!(document.path.parent(), fixture.path.parent());
            sources.insert(document.path.clone(), document.source.clone());
        }
        let candidate = profile::parse_planned_profile(
            &fixture.path,
            &ParseOptions::default(),
            sources,
            HashMap::new(),
        )
        .unwrap();
        assert_eq!(candidate.sections[0].entries.len(), 2);
        assert_eq!(candidate.include_requirements.len(), 3);
        assert!(
            graph
                .root
                .source
                .contains("#!MACOS-ONLY\n[Rule]\nFINAL,One\n")
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .unwrap();
        std::fs::write(&leaf, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            verify_cached_profile_section_graph_sources(&prepared)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn section_graph_preparation_resolves_offline_remote_children_and_rejects_changes() {
        let fixture = Fixture::new();
        let child_url = "https://sources.example.test/folder/child";
        let leaf_url = "https://sources.example.test/folder/leaf";
        let source = format!("[Proxy]\n#!include {child_url} #!MACOS-ONLY\n[Rule]\nFINAL,One\n");
        std::fs::write(&fixture.path, &source).unwrap();
        let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
        let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
        std::fs::create_dir_all(child.parent().unwrap()).unwrap();
        std::fs::write(
            &child,
            "[Proxy]\n#!include leaf //!REQUIREMENT CORE_VERSION<0\n",
        )
        .unwrap();
        std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
        let section = LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        assert_eq!(prepared.graph().new_documents.len(), 2);
        assert!(
            prepared
                .graph()
                .new_documents
                .iter()
                .any(|document| document.origin == Path::new(leaf_url))
        );
        assert!(!prepared.graph().root.source.contains(child_url));
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .unwrap();
        std::fs::write(&leaf, "[Proxy]\nOne = direct\n# changed remote source\n").unwrap();
        assert!(
            verify_cached_profile_section_graph_sources(&prepared)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert!(
            prepared
                .graph()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .unwrap();
        let next =
            crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
                .await
                .unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        assert!(
            verify_cached_profile_section_graph_sources(&prepared)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn unlink_ignores_conditions_in_sources_loaded_for_other_sections() {
        let fixture = Fixture::new();
        let other = fixture.root.join("Other.conf");
        let source = "[General]\n#!include Other.conf\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
        let other_source =
            "[General]\nloglevel=warning\n[Proxy]\n#!include missing.conf #!MACOS-ONLY\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&other, other_source).unwrap();
        let plan = fixture.plan("Proxy").await;
        assert!(plan.document.source.contains("#!include Other.conf"));
        assert!(!plan.document.source.contains("#!include Original.conf"));
        assert!(plan.document.source.contains("One = direct #!MACOS-ONLY"));
        verify_cached_profile_unlink(&plan, None).await.unwrap();
        let identity = fixture.publish(&plan);
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&other).unwrap(), other_source);
    }

    #[tokio::test]
    async fn managed_copy_materializes_bound_layers_and_seed_without_publishing() {
        let fixture = Fixture::new();
        let sub = fixture.root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let child = sub.join("Child.conf");
        let leaf = sub.join("Leaf.conf");
        let resource = sub.join("nested.rules");
        let root_source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n#!REQUIREMENT mock-condition\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\n#!include sub/Child.conf\r\n[Rule]\r\n#!include sub/Child.conf\r\n";
        let child_source = "[Proxy]\r\n#!include Leaf.conf\r\n[Rule]\r\nRULE-SET,nested.rules,DIRECT # preserved\r\nFINAL,One\r\n";
        let leaf_source = "[Proxy]\r\n# annotation\r\nOne = direct #!MACOS-ONLY\r\n";
        for (path, text) in [
            (&fixture.path, root_source),
            (&child, child_source),
            (&leaf, leaf_source),
            (&resource, "DOMAIN,nested.example.test\n"),
        ] {
            std::fs::write(path, text).unwrap();
        }
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let binding = checked["binding"].as_str().unwrap();
        let selected = [LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }];
        let editable = [LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        }];
        let plan = plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            None,
            &selected,
            &editable,
            binding,
        )
        .await
        .unwrap();
        assert!(
            plan.source()
                .contains("[Proxy]\r\n#!include https://profiles.example.test/managed\r\n")
        );
        assert!(
            plan.source()
                .contains("RULE-SET,sub/nested.rules,DIRECT # preserved\r\n")
        );
        assert!(plan.source().contains("#!REQUIREMENT mock-condition\r\n"));
        assert!(!plan.source().contains("MANAGED-CONFIG"));
        assert!(!plan.source().contains("Child.conf"));
        assert!(!plan.upstream_seed().contains("#!include"));
        assert!(
            plan.upstream_seed()
                .contains("One = direct #!MACOS-ONLY\r\n")
        );
        assert!(plan.upstream_seed().contains("# annotation\r\n"));
        verify_cached_managed_linked_copy(&plan).await.unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
        std::fs::write(&leaf, format!("{leaf_source}# external\r\n")).unwrap();
        assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
        std::fs::write(&leaf, leaf_source).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        let plan = plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            None,
            &selected,
            &editable,
            checked["binding"].as_str().unwrap(),
        )
        .await
        .unwrap();
        let replacement = sub.join("Replacement.conf");
        std::fs::write(&replacement, leaf_source).unwrap();
        std::fs::rename(&replacement, &leaf).unwrap();
        assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        let plan = plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            None,
            &selected,
            &editable,
            checked["binding"].as_str().unwrap(),
        )
        .await
        .unwrap();
        std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
        assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
    }

    #[tokio::test]
    async fn managed_copy_keeps_modules_external_and_rejects_invalid_selections() {
        let fixture = Fixture::new();
        let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
        std::fs::write(&fixture.path, source).unwrap();
        let modules = fixture.root.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = debug\n",
            )
            .unwrap();
        let checked =
            preview::validate_cached_document(&fixture.path, &fixture.cache, Some(&modules), None)
                .await
                .unwrap();
        let binding = checked["binding"].as_str().unwrap();
        let selected = [LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }];
        let editable = [LinkedProfileSection {
            name: "General".into(),
            arg: None,
        }];
        let plan = plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &selected,
            &editable,
            binding,
        )
        .await
        .unwrap();
        assert!(plan.source().contains("loglevel = info"));
        assert!(!plan.upstream_seed().contains("loglevel = debug"));
        assert!(
            plan_cached_managed_linked_copy(
                &fixture.path,
                &fixture.cache,
                Some(&modules),
                &editable,
                &editable,
                binding
            )
            .await
            .is_err()
        );
        assert!(
            plan_cached_managed_linked_copy(
                &fixture.path,
                &fixture.cache,
                Some(&modules),
                &[],
                &[],
                binding
            )
            .await
            .is_err()
        );
        assert!(
            plan_cached_managed_linked_copy(
                &fixture.path,
                &fixture.cache,
                Some(&modules),
                &[LinkedProfileSection {
                    name: "Missing".into(),
                    arg: None
                }],
                &editable,
                binding
            )
            .await
            .is_err()
        );
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = warning\n",
            )
            .unwrap();
        assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    }

    #[tokio::test]
    async fn managed_copy_uses_complete_offline_remote_sources_and_rejects_cache_changes() {
        let fixture = Fixture::new();
        let child_url = "https://sources.example.test/folder/child";
        let leaf_url = "https://sources.example.test/folder/leaf";
        let source = format!(
            "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include {child_url}\n[Rule]\nFINAL,One\n"
        );
        std::fs::write(&fixture.path, &source).unwrap();
        let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
        let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
        std::fs::create_dir_all(child.parent().unwrap()).unwrap();
        std::fs::write(&child, "[Proxy]\n#!include leaf\n").unwrap();
        let leaf_source = "[Proxy]\n# offline source\nOne = direct\n";
        std::fs::write(&leaf, leaf_source).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let selected = [LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        }];
        let editable = [LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }];
        let plan = plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            None,
            &selected,
            &editable,
            checked["binding"].as_str().unwrap(),
        )
        .await
        .unwrap();
        assert!(plan.source().contains("# offline source\nOne = direct\n"));
        assert!(!plan.source().contains(child_url));
        verify_cached_managed_linked_copy(&plan).await.unwrap();
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        std::fs::write(&leaf, format!("{leaf_source}# changed\n")).unwrap();
        assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
        std::fs::remove_file(&leaf).unwrap();
        assert!(
            preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
                .await
                .is_err()
        );
        assert!(
            plan_cached_managed_linked_copy(
                &fixture.path,
                &fixture.cache,
                None,
                &selected,
                &editable,
                &plan.binding
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn managed_graph_preparation_separates_editable_sources_from_upstream_seed() {
        let fixture = Fixture::new();
        let root_source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[General]\r\n#!include Original.conf #!IOS-ONLY\r\n[Proxy]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One\r\n";
        let child_source = "[General]\r\n#!include Leaf.conf #!MACOS-ONLY\r\n[Proxy]\r\n#!include Leaf.conf #!IOS-ONLY\r\n";
        let leaf = fixture.root.join("Leaf.conf");
        let leaf_source = "[General]\r\nloglevel = info #!TVOS-ONLY\r\n[Proxy]\r\nOne = direct\r\n";
        std::fs::write(&fixture.path, root_source).unwrap();
        std::fs::write(&fixture.upstream, child_source).unwrap();
        std::fs::write(&leaf, leaf_source).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        for selected in [
            vec![],
            vec![LinkedProfileSection {
                name: "Proxy".into(),
                arg: None,
            }],
        ] {
            let request = CachedManagedLinkedCopyRequest {
                path: fixture.path.clone(),
                cache_dir: fixture.cache.clone(),
                installed_dir: None,
                sections: selected,
                editable_sections: vec![LinkedProfileSection {
                    name: "General".into(),
                    arg: None,
                }],
                expected_binding: checked["binding"].as_str().unwrap().into(),
            };
            let plan =
                prepare_cached_managed_profile_graph(&request, &fixture.root.join("Copy.conf"))
                    .await
                    .unwrap();
            assert!(plan.source().contains("#!IOS-ONLY\r\n"));
            assert!(!plan.source().contains("MANAGED-CONFIG"));
            assert!(plan.upstream_seed().contains("#!IOS-ONLY\r\n"));
            assert!(plan.upstream_seed().contains("#!MACOS-ONLY\r\n"));
            assert_eq!(plan.seed_documents().len(), 4);
            assert_eq!(
                plan.creations().len(),
                if request.sections.is_empty() { 4 } else { 2 }
            );
            for document in plan.creations() {
                assert!(!document.path.exists());
                let name = document.path.file_name().unwrap().to_str().unwrap();
                assert!(!plan.upstream_seed().contains(name));
                assert!(
                    plan.seed_documents()
                        .iter()
                        .all(|seed| !seed.source.contains(name))
                );
            }
            verify_cached_managed_profile_graph(&plan).await.unwrap();
            verify_managed_graph_publication(&plan).await;
            std::fs::write(&leaf, leaf_source.replace("info", "debug")).unwrap();
            assert!(verify_cached_managed_profile_graph(&plan).await.is_err());
            std::fs::write(&leaf, leaf_source).unwrap();
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
            assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
        }
        // The public unlink path still refuses managed originals.
        assert!(
            prepare_cached_profile_section_graph(
                &fixture.path,
                &fixture.cache,
                None,
                &LinkedProfileSection {
                    name: "General".into(),
                    arg: None
                },
                Some(checked["binding"].as_str().unwrap())
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn managed_graph_preparation_keeps_offline_remote_seed_sources_bound() {
        let fixture = Fixture::new();
        let url = "https://sources.example.test/folder/child";
        let leaf_url = "https://sources.example.test/folder/leaf";
        let source = format!(
            "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include {url} #!MACOS-ONLY\n[Rule]\nFINAL,One\n"
        );
        std::fs::write(&fixture.path, &source).unwrap();
        let child = remote_cache::cache_file(&fixture.cache, "include", url);
        let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
        std::fs::create_dir_all(child.parent().unwrap()).unwrap();
        let child_source = "[Proxy]\n#!include leaf #!IOS-ONLY\n";
        let leaf_source = "[Proxy]\nOne = direct #!TVOS-ONLY\n";
        std::fs::write(&child, child_source).unwrap();
        std::fs::write(&leaf, leaf_source).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let request = CachedManagedLinkedCopyRequest {
            path: fixture.path.clone(),
            cache_dir: fixture.cache.clone(),
            installed_dir: None,
            sections: vec![LinkedProfileSection {
                name: "Proxy".into(),
                arg: None,
            }],
            editable_sections: vec![LinkedProfileSection {
                name: "General".into(),
                arg: None,
            }],
            expected_binding: checked["binding"].as_str().unwrap().into(),
        };
        let plan = prepare_cached_managed_profile_graph(&request, &fixture.root.join("Copy.conf"))
            .await
            .unwrap();
        assert!(plan.creations().is_empty());
        assert_eq!(plan.seed_documents().len(), 2);
        assert!(
            plan.source()
                .contains("#!include https://profiles.example.test/managed\n")
        );
        assert!(
            plan.seed_documents()
                .iter()
                .any(|document| document.source.contains("#!IOS-ONLY"))
        );
        assert!(
            plan.seed_documents()
                .iter()
                .any(|document| document.source.contains("#!TVOS-ONLY"))
        );
        verify_cached_managed_profile_graph(&plan).await.unwrap();
        verify_managed_graph_publication(&plan).await;
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        for document in plan.seed_documents() {
            assert!(
                !remote_cache::cache_file(
                    &fixture.cache,
                    "include",
                    &document.path.to_string_lossy()
                )
                .exists()
            );
        }
        std::fs::write(&leaf, leaf_source.replace("direct", "reject")).unwrap();
        assert!(verify_cached_managed_profile_graph(&plan).await.is_err());
    }

    async fn verify_managed_graph_publication(plan: &CachedManagedProfileGraphPreparation) {
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
        use std::io::Write;
        let mut receipts = Vec::new();
        for (path, source) in plan
            .creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .chain(std::iter::once((plan.target(), plan.source())))
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap();
            file.write_all(source.as_bytes()).unwrap();
            receipts.push(PublishedProfileSource {
                path: path.into(),
                identity: super::super::profile_file_management::file_identity(&file)
                    .unwrap()
                    .unwrap(),
            });
        }
        assert!(verify_cached_managed_profile_graph(plan).await.is_err());
        assert!(
            verify_cached_managed_profile_graph_phase(
                plan,
                ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
            )
            .await
            .is_err()
        );
        verify_cached_managed_profile_graph_phase(
            plan,
            ProfileSourceEditPhase::Published(&receipts),
        )
        .await
        .unwrap();
        let path = &receipts[0].path;
        let source = std::fs::read(path).unwrap();
        let replacement = plan
            .target()
            .parent()
            .unwrap()
            .join("ExternalReplacement.tmp");
        std::fs::write(&replacement, &source).unwrap();
        std::fs::rename(&replacement, path).unwrap();
        assert!(
            verify_cached_managed_profile_graph_phase(
                plan,
                ProfileSourceEditPhase::Published(&receipts)
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(path).unwrap(), source);
        for receipt in receipts.iter().skip(1) {
            std::fs::remove_file(&receipt.path).unwrap();
        }
        assert!(
            verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Restored(&[]))
                .await
                .is_err()
        );
        std::fs::remove_file(path).unwrap();
        verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Restored(&[]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn managed_copy_rejects_conditional_includes_and_nonmanaged_originals() {
        let fixture = Fixture::new();
        let editable = [LinkedProfileSection {
            name: "General".into(),
            arg: None,
        }];
        for source in [
            "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n",
            "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
        ] {
            std::fs::write(&fixture.path, source).unwrap();
            let checked =
                preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
                    .await
                    .unwrap();
            assert_eq!(checked["valid"], true);
            let binding = checked["binding"].as_str().unwrap();
            assert!(
                plan_cached_managed_linked_copy(
                    &fixture.path,
                    &fixture.cache,
                    None,
                    &[],
                    &editable,
                    binding
                )
                .await
                .is_err()
            );
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        }
        assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn linked_copy_keeps_conditional_synchronized_sections_bound_to_original() {
        for independent_include in [false, true] {
            let fixture = Fixture::new();
            let general = if independent_include {
                "[General]\r\n#!include Original.conf\r\n"
            } else {
                "[General]\r\nloglevel = info\r\n"
            };
            let source = format!(
                "{general}[Proxy]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One\r\n"
            );
            let upstream = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n";
            std::fs::write(&fixture.path, &source).unwrap();
            std::fs::write(&fixture.upstream, upstream).unwrap();
            let checked =
                preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
                    .await
                    .unwrap();
            assert_eq!(checked["valid"], true);
            let binding = checked["binding"].as_str().unwrap();
            let selected = [LinkedProfileSection {
                name: "Proxy".into(),
                arg: None,
            }];
            let prepared =
                prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &selected, binding)
                    .await
                    .unwrap();
            let candidate = prepared["source"].as_str().unwrap();
            assert!(candidate.contains("[Proxy]\r\n#!include Linked.conf\r\n"));
            assert!(candidate.contains("loglevel = info\r\n"));
            assert!(!candidate.contains("Original.conf"));
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
            assert_eq!(
                std::fs::read_to_string(&fixture.upstream).unwrap(),
                upstream
            );
            assert!(!fixture.root.join("Copy.conf").exists());
            assert!(
                prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &[], binding)
                    .await
                    .is_err(),
                "Independent conditional sections must not be flattened"
            );
            let copy = fixture.root.join("Copy.conf");
            std::fs::write(&copy, candidate).unwrap();
            std::fs::write(
                &fixture.upstream,
                "[General]\r\nloglevel = warning\r\n[Proxy]\r\nOne = reject\r\n",
            )
            .unwrap();
            let parsed = profile::parse_file(&copy, &ParseOptions::default()).unwrap();
            let proxy = parsed
                .sections
                .iter()
                .find(|section| section.name == "Proxy")
                .unwrap();
            assert!(
                matches!(&proxy.entries[0], profile::Entry::Named { name, body, .. } if name == "One" && body == "reject")
            );
            let general = parsed
                .sections
                .iter()
                .find(|section| section.name == "General")
                .unwrap();
            assert!(
                matches!(&general.entries[0], profile::Entry::KeyValue { value, .. } if value == "info")
            );
            assert!(
                prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &selected, binding)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn materialization_combines_detached_sections_and_guards_deep_sources() {
        let fixture = Fixture::new();
        let sub = fixture.root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let upstream = sub.join("Original.conf");
        let leaf = sub.join("Leaf.conf");
        let resources = sub.join("nested.rules");
        let root_source = "[General]\r\nloglevel=info # independent\r\n[Proxy]\r\n#!include sub/Original.conf\r\n[Rule]\r\n#!include sub/Original.conf\r\n";
        let upstream_source = "[Proxy]\r\n#!include Leaf.conf\r\n[Rule]\r\nRULE-SET,nested.rules,DIRECT # resource\r\nFINAL,One\r\n";
        let leaf_source = "[Proxy]\r\n# retained\r\nOne = direct #!MACOS-ONLY\r\n";
        std::fs::write(&fixture.path, root_source).unwrap();
        std::fs::write(&upstream, upstream_source).unwrap();
        std::fs::write(&leaf, leaf_source).unwrap();
        std::fs::write(&resources, "DOMAIN,nested.example.test\n").unwrap();
        let plan = plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert!(!plan.source().contains("#!include"));
        assert!(plan.source().contains("One = direct #!MACOS-ONLY\r\n"));
        assert!(plan.source().contains("# retained\r\n"));
        assert!(plan.source().contains("RULE-SET,sub/nested.rules,DIRECT"));
        assert!(plan.source().contains("loglevel=info # independent\r\n"));
        verify_cached_profile_materialization(&plan).await.unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&upstream).unwrap(), upstream_source);
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        std::fs::write(&leaf, format!("{leaf_source}# external edit\r\n")).unwrap();
        assert!(verify_cached_profile_materialization(&plan).await.is_err());
        std::fs::write(&leaf, leaf_source).unwrap();
        let rebound =
            plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None)
                .await
                .unwrap();
        let replacement = sub.join("Replacement.conf");
        std::fs::write(&replacement, leaf_source).unwrap();
        std::fs::rename(&replacement, &leaf).unwrap();
        assert!(
            verify_cached_profile_materialization(&rebound)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
    }

    #[tokio::test]
    async fn materialization_keeps_installed_module_overrides_external_and_bound() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.path,
            "[General]\n#!include Original.conf\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
        )
        .unwrap();
        std::fs::write(
            &fixture.upstream,
            "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
        )
        .unwrap();
        let modules = fixture.root.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = debug\n",
            )
            .unwrap();
        let plan = plan_cached_profile_materialization(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            None,
        )
        .await
        .unwrap();
        assert!(plan.source().contains("loglevel = info"));
        assert!(!plan.source().contains("loglevel = debug"));
        assert!(plan.source().contains("One = direct"));
        verify_cached_profile_materialization(&plan).await.unwrap();
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = warning\n",
            )
            .unwrap();
        assert!(verify_cached_profile_materialization(&plan).await.is_err());
    }

    #[tokio::test]
    async fn materialization_rejects_conditional_include_without_changing_sources() {
        let fixture = Fixture::new();
        let source = "[Proxy]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
        std::fs::write(&fixture.path, source).unwrap();
        let result =
            plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None).await;
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    }

    #[tokio::test]
    async fn cached_unlink_verifies_atomic_publication_and_keeps_original_untouched() {
        let fixture = Fixture::new();
        let original = std::fs::read(&fixture.upstream).unwrap();
        let plan = fixture.plan("Proxy").await;
        assert!(plan.document.source.contains("# source annotation"));
        assert!(plan.document.source.contains("#!MACOS-ONLY"));
        assert!(!plan.document.source.contains("#!include"));
        // The native client returns the complete envelope for verification.
        let plan: CachedProfileUnlinkPlan =
            serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
        verify_cached_profile_unlink(&plan, None).await.unwrap();
        let identity = fixture.publish(&plan);
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .unwrap();
        assert!(verify_cached_profile_unlink(&plan, None).await.is_err());
        assert!(
            verify_cached_profile_unlink(&plan, Some([0, 0]))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&fixture.upstream).unwrap(), original);
    }

    #[tokio::test]
    async fn detached_dependency_is_still_guarded_after_publication() {
        let fixture = Fixture::new();
        let plan = fixture.plan("Proxy").await;
        let identity = fixture.publish(&plan);
        std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            verify_cached_profile_unlink(&plan, Some(identity))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn publication_verification_accepts_reload_generation_but_guards_old_sources() {
        use crate::runtime::provider::cache_generation::CacheGeneration;

        let fixture = Fixture::new();
        let initial = CacheGeneration::begin(&fixture.cache).await.unwrap();
        initial.prepare_commit().unwrap();
        initial.commit().unwrap();
        let plan = fixture.plan("Proxy").await;
        let identity = fixture.publish(&plan);
        let next = CacheGeneration::begin(&fixture.cache).await.unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        assert_ne!(plan.cache_generation, next.directory());
        assert!(
            verify_cached_profile_unlink(&plan, Some(identity))
                .await
                .is_err()
        );
        verify_cached_profile_unlink_publication(&plan, identity)
            .await
            .unwrap();
        std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            verify_cached_profile_unlink_publication(&plan, identity)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn annotated_include_sites_are_not_silently_removed() {
        let fixture = Fixture::new();
        let nested = fixture.root.join("Nested.conf");
        std::fs::write(&nested, "[Proxy]\nOne = direct\n").unwrap();
        for annotation in ["# source note", "; source note", "// source note"] {
            std::fs::write(
                &fixture.upstream,
                format!("[Proxy]\n#!include Nested.conf {annotation}\n"),
            )
            .unwrap();
            let plan = plan_cached_profile_unlink(
                &fixture.path,
                &fixture.cache,
                None,
                &LinkedProfileSection {
                    name: "Proxy".into(),
                    arg: None,
                },
                None,
            )
            .await
            .unwrap();
            assert!(
                plan.document
                    .source
                    .contains(&format!("{annotation}\nOne = direct"))
            );
            verify_cached_profile_unlink(&plan, None).await.unwrap();
            assert!(
                std::fs::read_to_string(&fixture.path)
                    .unwrap()
                    .contains("#!include")
            );
        }
    }

    #[tokio::test]
    async fn local_rule_contents_and_new_fallback_shadow_are_guarded() {
        let fixture = Fixture::new();
        let nested = fixture.root.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(
            &fixture.path,
            "[Proxy]\nOne = direct\n[Rule]\n#!include Nested/Original.conf\nFINAL,One\n",
        )
        .unwrap();
        std::fs::write(
            nested.join("Original.conf"),
            "[Rule]\nRULE-SET,rules.list,One\n",
        )
        .unwrap();
        std::fs::write(nested.join("rules.list"), "RULE-SET,leaf.list\n").unwrap();
        let leaf = fixture.root.join("leaf.list");
        std::fs::write(&leaf, "DOMAIN,original.example.test\n").unwrap();
        let plan = fixture.plan("Rule").await;
        verify_cached_profile_unlink(&plan, None).await.unwrap();
        std::fs::write(&leaf, "DOMAIN,changed.example.test\n").unwrap();
        assert!(verify_cached_profile_unlink(&plan, None).await.is_err());
        std::fs::write(&leaf, "DOMAIN,original.example.test\n").unwrap();
        // Writing restores bytes but not every platform's metadata; make a new plan.
        let plan = fixture.plan("Rule").await;
        let identity = fixture.publish(&plan);
        std::fs::write(nested.join("leaf.list"), "DOMAIN,original.example.test\n").unwrap();
        assert!(
            verify_cached_profile_unlink(&plan, Some(identity))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn remote_include_uses_bound_cache_without_upstream_requests() {
        let fixture = Fixture::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!(
            "http://127.0.0.1:{}/profile?token=mock-secret",
            listener.local_addr().unwrap().port()
        );
        std::fs::write(
            &fixture.path,
            format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,One\n"),
        )
        .unwrap();
        let cached = remote_cache::cache_file(&fixture.cache, "include", &url);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, "[Proxy]\nOne = direct\n").unwrap();
        let plan = fixture.plan("Proxy").await;
        verify_cached_profile_unlink(&plan, None).await.unwrap();
        let identity = fixture.publish(&plan);
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .unwrap();
        let next =
            crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
                .await
                .unwrap();
        next.prepare_commit().unwrap();
        next.commit().unwrap();
        verify_cached_profile_unlink_publication(&plan, identity)
            .await
            .unwrap();
        let successor = remote_cache::cache_file(next.directory(), "include", &url);
        // Even a comment-only update must not be accepted as the bound source.
        std::fs::write(&successor, "[Proxy]\nOne = direct\n# changed upstream\n").unwrap();
        assert!(
            verify_cached_profile_unlink_publication(&plan, identity)
                .await
                .is_err()
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        std::fs::write(&cached, "[Proxy]\nOne = reject\n").unwrap();
        let error = verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("mock-secret"));
    }

    #[tokio::test]
    async fn unlink_does_not_materialize_enabled_module_overrides() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.path,
            "[General]\n#!include Original.conf\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n",
        )
        .unwrap();
        std::fs::write(&fixture.upstream, "[General]\nloglevel = info\n").unwrap();
        let modules = fixture.root.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = debug\n",
            )
            .unwrap();
        let plan = plan_cached_profile_unlink(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &LinkedProfileSection {
                name: "General".into(),
                arg: None,
            },
            None,
        )
        .await
        .unwrap();
        assert!(plan.document.source.contains("loglevel = info"));
        assert!(!plan.document.source.contains("loglevel = debug"));
        let identity = fixture.publish(&plan);
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .unwrap();
    }
}
