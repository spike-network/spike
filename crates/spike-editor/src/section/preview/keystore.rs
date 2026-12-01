use super::core::*;
use super::documents::{
    validate_cached_document_edit, validate_cached_document_edit_with_guard,
    validate_cached_section,
};
use super::named_tunnel::*;
use crate::profile::{ParseOptions, Profile};
use crate::runtime::provider::{remote_cache, remote_include};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Immutable cache-only profile namespace for an editor test, separate from its draft.
///
/// This does not own a runtime or authorize result publication. The caller must
/// additionally bind the active runtime and network revision, and verify all
/// bindings before constructing network state and before publishing results.
/// Referenced script bodies, policy providers and other runtime resource bytes
/// are not retained here; the session assembler must bind and load them too.
#[doc(hidden)]
pub struct EditorTestSources {
    path: PathBuf,
    cache_root: PathBuf,
    installed_dir: Option<PathBuf>,
    loaded: remote_include::ProfileWithDocuments,
    binding: String,
}

/// Sequential Keystore edits against bound physical text, for private tests only.
/// Deliberately has no Debug implementation: mutations contain key material.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorKeystoreDraft {
    pub expected_binding: String,
    pub sources: Vec<EditorKeystoreDraftSource>,
    /// Applied after legacy per-source edits, in the original user action order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<EditorKeystoreDraftStep>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EditorKeystoreDraftStep {
    Mutation {
        path: PathBuf,
        mutation: crate::profile::KeystoreProfileMutation,
    },
    Rename {
        path: PathBuf,
        line: usize,
        expected_raw_line: String,
        name: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorKeystoreDraftSource {
    pub path: PathBuf,
    pub original: String,
    pub mutations: Vec<crate::profile::KeystoreProfileMutation>,
}

impl EditorKeystoreDraft {
    pub(crate) fn validate_input(&self) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= 4 * 1024 * 1024
                && self.expected_binding.len() <= 1024
                && (!self.sources.is_empty() || !self.steps.is_empty())
                && self.sources.len() <= 128
                && self
                    .sources
                    .iter()
                    .all(|source| !source.mutations.is_empty()
                        && source.path.as_os_str().as_encoded_bytes().len() <= 4096)
                && self
                    .sources
                    .iter()
                    .map(|source| source.mutations.len())
                    .sum::<usize>()
                    .saturating_add(self.steps.len())
                    <= 256,
            "Editor Keystore draft exceeds the input limit"
        );
        Ok(())
    }
}

fn bound_keystore_draft_entries(
    baseline: &str,
    candidate: &str,
) -> Result<
    Vec<(
        crate::profile::KeystoreProfileEntry,
        crate::profile::KeystoreProfileEntry,
    )>,
> {
    let original_entries = crate::profile::keystore_profile_entries(baseline)
        .map_err(|_| anyhow!("Invalid Keystore original"))?;
    let candidate_entries = crate::profile::keystore_profile_entries(candidate)
        .map_err(|_| anyhow!("Invalid Keystore candidate"))?;
    ensure!(
        original_entries.len() == candidate_entries.len(),
        "Dependency edit changed Keystore declarations"
    );
    let pairs: Vec<_> = original_entries
        .into_iter()
        .zip(candidate_entries)
        .collect();
    ensure!(
        pairs.iter().all(|(original, candidate)| {
            original.raw_line == candidate.raw_line
                || (!baseline.ends_with('\n')
                    && original.line == baseline.lines().count()
                    && (candidate.raw_line.strip_suffix("\r\n")
                        == Some(original.raw_line.as_str())
                        || candidate.raw_line.strip_suffix('\n')
                            == Some(original.raw_line.as_str())))
        }),
        "Dependency edit changed Keystore declarations"
    );
    Ok(pairs)
}

fn apply_keystore_draft_mutation(
    baseline: &mut String,
    candidate: &mut String,
    mutation: &crate::profile::KeystoreProfileMutation,
) -> Result<()> {
    let entries = bound_keystore_draft_entries(baseline, candidate)?;
    let mut rebased = mutation.clone();
    use crate::profile::KeystoreProfileMutation;
    match &mut rebased {
        KeystoreProfileMutation::Update {
            line,
            expected_raw_line,
            ..
        }
        | KeystoreProfileMutation::Duplicate {
            line,
            expected_raw_line,
            ..
        }
        | KeystoreProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            let (_, candidate) = entries
                .iter()
                .find(|(original, _)| {
                    original.line == *line && original.raw_line == *expected_raw_line
                })
                .context("Keystore draft row changed")?;
            // Node/tunnel inserts can shift lines but cannot alter key declarations.
            *line = candidate.line;
            *expected_raw_line = candidate.raw_line.clone();
        }
        KeystoreProfileMutation::Add { .. } => {}
    }
    *baseline = crate::profile::edit_keystore_profile_entry(baseline, mutation)
        .map_err(|_| anyhow!("Invalid Keystore draft mutation"))?;
    *candidate = crate::profile::edit_keystore_profile_entry(candidate, &rebased)
        .map_err(|_| anyhow!("Invalid rebased Keystore draft mutation"))?;
    Ok(())
}

pub(crate) struct EditorKeystoreCandidate {
    pub(crate) namespace: remote_include::ProfileWithDocuments,
    pub(crate) documents: Vec<crate::profile::PolicyFileEdit>,
    pub(crate) new_documents: Vec<crate::profile::PlannedLinkedSectionDocument>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EditorProxySaveDraft {
    Proxy {
        proxy_path: PathBuf,
        mutation: crate::file::named_tunnel_editor::ProxyDraftMutation,
    },
    NamedTunnel {
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
        original_name: Option<String>,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorProxyKeystoreEditPlan {
    pub profile_path: PathBuf,
    pub cache_dir: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub namespace_binding: String,
    pub documents: Vec<crate::profile::PolicyFileEdit>,
    pub fingerprints: Vec<crate::file::management::ProfileFileFingerprint>,
    pub source_targets: Vec<crate::profile_source_edit::ProfileSourceTarget>,
    pub validation: CachedNamedTunnelEditValidation,
    pub sections: Vec<crate::profile::LinkedProfileSection>,
    pub shared_references: Vec<crate::profile::KeystoreReferenceChange>,
    pub acknowledge_shared_references: bool,
}

/// Guard immutable dependencies while an owned batch is only partly written.
/// Expected temporary reference gaps do not authorize activation: the complete
/// published candidate must still pass verify_editor_proxy_keystore_edit.
pub(crate) async fn verify_editor_proxy_keystore_publication_dependencies(
    plan: &EditorProxyKeystoreEditPlan,
) -> Result<()> {
    let edited: Vec<_> = plan
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| doc.path.clone())
        .collect();
    let validation = validate_cached_document_edit_with_guard(
        &plan.profile_path,
        &plan.cache_dir,
        plan.installed_dir.as_deref(),
        &edited,
        None,
        None,
        CachedEditGuardKind::Generation,
    )
    .await?;
    ensure!(
        validation["guard_binding"].as_str() == Some(plan.validation.guard_binding.as_str()),
        "Publication dependencies changed"
    );
    Ok(())
}

/// Verify Core-planned physical writes and the complete cached namespace. A
/// preview with unacknowledged shared consumers cannot approve publication.
pub async fn verify_editor_proxy_keystore_edit(
    plan: &EditorProxyKeystoreEditPlan,
    phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
    after_runtime_reload: bool,
) -> Result<Value> {
    use crate::profile_source_edit::{ProfileSourceEditPhase, verify_profile_source_edit};
    ensure!(
        plan.shared_references.is_empty() || plan.acknowledge_shared_references,
        "Keystore material is shared; confirm the affected references"
    );
    let verify = || {
        let phase = match &phase {
            ProfileSourceEditPhase::Original => ProfileSourceEditPhase::Original,
            ProfileSourceEditPhase::Published(identities) => {
                ProfileSourceEditPhase::Published(identities)
            }
            ProfileSourceEditPhase::Restored(identities) => {
                ProfileSourceEditPhase::Restored(identities)
            }
        };
        verify_profile_source_edit(
            &plan.documents,
            &plan.fingerprints,
            &plan.source_targets,
            phase,
        )
    };
    verify()?;
    if matches!(phase, ProfileSourceEditPhase::Original) {
        load_cached_sources(
            &plan.profile_path,
            &plan.cache_dir,
            plan.installed_dir.as_deref(),
            Some(&plan.namespace_binding),
        )
        .await?;
    }
    let edited: Vec<_> = plan
        .documents
        .iter()
        .filter(|document| document.original != document.source)
        .map(|document| document.path.clone())
        .collect();
    let (kind, guard) = if after_runtime_reload {
        (
            CachedEditGuardKind::Publication,
            &plan.validation.publication_guard_binding,
        )
    } else {
        (
            CachedEditGuardKind::Generation,
            &plan.validation.guard_binding,
        )
    };
    let validation = validate_cached_document_edit_with_guard(
        &plan.profile_path,
        &plan.cache_dir,
        plan.installed_dir.as_deref(),
        &edited,
        Some(guard),
        Some(&plan.validation.error_ids),
        kind,
    )
    .await?;
    if matches!(phase, ProfileSourceEditPhase::Published(_)) {
        for section in &plan.sections {
            validate_cached_section(
                &plan.profile_path,
                &plan.cache_dir,
                plan.installed_dir.as_deref(),
                &section.name,
                section.arg.as_deref(),
                validation["binding"].as_str(),
            )
            .await?;
        }
    }
    verify()?;
    Ok(validation)
}

impl EditorTestSources {
    pub(crate) async fn plan_tailscale_identity_save(
        &self,
        node: EditorProxySaveDraft,
        keystore: Option<&EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<(
        EditorProxyKeystoreEditPlan,
        remote_include::ProfileWithDocuments,
    )> {
        let EditorProxySaveDraft::NamedTunnel { draft, .. } = &node else {
            return Err(anyhow!("Identity save requires a bound named tunnel"));
        };
        ensure!(
            draft
                .mutation
                .definition()
                .protocol
                .eq_ignore_ascii_case("tailscale"),
            "Identity save requires a Tailscale node"
        );
        let plan = if let Some(keystore) = keystore {
            self.plan_proxy_keystore_edit(node, keystore, acknowledge_shared_references)
                .await?
        } else {
            let EditorProxySaveDraft::NamedTunnel {
                mut draft,
                original_name,
            } = node
            else {
                unreachable!("named tunnel checked above")
            };
            ensure!(
                draft.profile_path.canonicalize()? == self.path.canonicalize()?,
                "Identity save profile changed"
            );
            draft.installed_dir = self.installed_dir.clone();
            let envelope = if let Some(original_name) = original_name {
                plan_cached_copied_named_tunnel_proxy_edit(
                    &self.cache_root,
                    &self.binding,
                    draft,
                    &original_name,
                )
                .await?
            } else {
                plan_cached_named_tunnel_proxy_edit(&self.cache_root, &self.binding, draft).await?
            };
            verify_cached_named_tunnel_proxy_edit(&envelope, None).await?;
            EditorProxyKeystoreEditPlan {
                profile_path: envelope.profile_path,
                cache_dir: envelope.cache_dir,
                installed_dir: envelope.installed_dir,
                namespace_binding: envelope.namespace_binding,
                documents: envelope.plan.documents,
                fingerprints: envelope.plan.fingerprints,
                source_targets: envelope.plan.source_targets,
                sections: vec![crate::profile::LinkedProfileSection {
                    name: envelope.plan.section,
                    arg: Some(envelope.plan.name),
                }],
                validation: envelope.validation,
                shared_references: Vec::new(),
                acknowledge_shared_references: false,
            }
        };
        verify_editor_proxy_keystore_edit(
            &plan,
            crate::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await?;
        let candidate = self
            .bound_document_draft_candidate(None, &plan.documents)
            .await?;
        let previous_errors: BTreeSet<_> =
            document_errors(&self.loaded.profile).into_iter().collect();
        ensure!(
            document_errors(&candidate.namespace.profile)
                .iter()
                .all(|error| previous_errors.contains(error)),
            "Identity save introduces invalid declarations or references"
        );
        self.verify().await?;
        Ok((plan, candidate.namespace))
    }

    /// Repair UI selections after already validated rename steps. Use the same
    /// ASCII name matching as Keystore references, without compiling a node form.
    pub async fn resolve_keystore_draft_selections(
        &self,
        draft: &EditorKeystoreDraft,
        since_step: usize,
        mut values: Vec<Option<String>>,
    ) -> Result<Vec<Option<String>>> {
        ensure!(
            since_step <= draft.steps.len() && values.len() <= 128,
            "Invalid Keystore selection cursor or count"
        );
        self.keystore_draft_candidate(draft, &[]).await?;
        for step in draft.steps.iter().skip(since_step) {
            if let EditorKeystoreDraftStep::Rename {
                expected_raw_line,
                name,
                ..
            } = step
            {
                let entries = crate::profile::keystore_profile_entries(&format!(
                    "[Keystore]\n{expected_raw_line}"
                ))
                .map_err(|_| anyhow!("Keystore selection unavailable"))?;
                let old = entries.first().context("Keystore selection unavailable")?;
                for value in &mut values {
                    if value
                        .as_deref()
                        .is_some_and(|value| value.trim().eq_ignore_ascii_case(&old.name))
                    {
                        *value = Some(name.clone());
                    }
                }
            }
        }
        self.verify().await?;
        Ok(values)
    }

    /// Plan a rename against staged Keystore contents. Document originals in this
    /// plan are candidate text, not disk publication guards; callers must retain
    /// the bound physical originals when composing the eventual save transaction.
    pub async fn plan_keystore_draft_rename(
        &self,
        draft: &EditorKeystoreDraft,
        source_path: &Path,
        line: usize,
        expected_raw_line: &str,
        name: &str,
    ) -> Result<crate::profile::PolicyFileRenamePlan> {
        let candidate = self.keystore_draft_candidate(draft, &[]).await?;
        let prepare = || -> Result<crate::profile::PolicyFileRenamePlan> {
            ensure!(
                source_path.is_absolute() && std::fs::symlink_metadata(source_path)?.is_file(),
                "Keystore rename requires a regular local source"
            );
            let selected = source_path.canonicalize()?;
            let mut readonly = resolved_module_paths(&self.path, self.installed_dir.as_deref())?
                .into_iter()
                .map(|path| path.canonicalize())
                .collect::<std::io::Result<BTreeSet<_>>>()?;
            let external_sources =
                !readonly.is_empty() || !candidate.namespace.remote_documents.is_empty();
            let mut writable = BTreeSet::new();
            for section in ["Keystore", "Proxy", "MITM"] {
                let catalog =
                    crate::profile::profile_section_source_catalog(&self.path, section, None)
                        .map_err(|error| anyhow!(error))?;
                readonly.extend(
                    catalog
                        .sources
                        .into_iter()
                        .filter(|source| source.read_only)
                        .map(|source| source.path),
                );
                writable.extend(catalog.documents.into_iter().map(|document| document.path));
            }
            let protected: Vec<_> = [
                Some(self.cache_root.as_path()),
                self.installed_dir.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter_map(|path| path.canonicalize().ok())
            .collect();
            let documents: BTreeMap<_, _> = candidate
                .documents
                .into_iter()
                .filter(|document| {
                    writable.contains(&document.path)
                        && !readonly.contains(&document.path)
                        && !protected.iter().any(|root| document.path.starts_with(root))
                })
                .map(|document| (document.path, document.source))
                .collect();
            ensure!(
                documents.contains_key(&selected),
                "Keystore rename source is read-only or unrelated"
            );
            let mut plan = crate::profile::plan_resolved_file_entry_rename(
                &candidate.namespace.profile,
                documents,
                &selected,
                line,
                expected_raw_line,
                name,
                true,
            )
            .map_err(|error| anyhow!(error))?;
            plan.external_references |= external_sources;
            Ok(plan)
        };
        // Keystore parser errors can contain material, declaration names or URLs.
        let result = prepare().map_err(|_| anyhow!(
            "Keystore draft rename is unavailable; check editable sources, name conflicts and read-only references; reload"
        ))?;
        self.verify().await?;
        Ok(result)
    }

    pub async fn preview_keystore_draft(
        &self,
        draft: Option<&EditorKeystoreDraft>,
    ) -> Result<Value> {
        self.verify().await?;
        let candidate = match draft {
            Some(draft) => self.keystore_draft_profile(draft).await?,
            None => self.loaded.profile.clone(),
        };
        let source =
            crate::profile::profile_section_view_source(&candidate, "Keystore", None, None)
                .map_err(|_| anyhow!("Keystore choices unavailable"))?;
        let entries = crate::profile::keystore_profile_entries(&source)
            .map_err(|_| anyhow!("Keystore choices unavailable"))?;
        let mut items = BTreeMap::new();
        for entry in entries {
            let key = entry.name.to_ascii_lowercase();
            if let Some((previous, _)) = items.get(&key) {
                ensure!(previous == &entry.name, "Keystore item name collision");
            }
            items.insert(key, (entry.name, entry.kind));
        }
        let names = |wanted| {
            items
                .values()
                .filter_map(|(name, kind)| (*kind == Some(wanted)).then_some(name.clone()))
                .collect::<Vec<_>>()
        };
        self.verify().await?;
        Ok(serde_json::json!({
            "binding": self.binding,
            "client_certificate_names": names(crate::profile::KeystoreKind::P12),
            "private_key_names": names(crate::profile::KeystoreKind::OpensshPrivateKey),
            "wireguard_private_key_names": names(crate::profile::KeystoreKind::WireguardPrivateKey),
        }))
    }

    async fn plan_proxy_save_draft(
        &self,
        node: EditorProxySaveDraft,
    ) -> Result<PlannedProxySaveDraft> {
        use crate::file::named_tunnel_editor::ProxyDraftMutation;
        match node {
            EditorProxySaveDraft::Proxy {
                proxy_path,
                mutation,
            } => {
                ensure!(
                    proxy_path.is_absolute() && std::fs::symlink_metadata(&proxy_path)?.is_file(),
                    "Node draft requires a regular source"
                );
                ensure!(
                    !matches!(
                        mutation.definition().protocol.to_ascii_lowercase().as_str(),
                        "wireguard" | "tailscale"
                    ),
                    "Named tunnel nodes require their bound source draft"
                );
                let path = proxy_path.canonicalize()?;
                let modules = resolved_module_paths(&self.path, self.installed_dir.as_deref())?
                    .into_iter()
                    .map(|path| path.canonicalize())
                    .collect::<std::io::Result<BTreeSet<_>>>()?;
                ensure!(!modules.contains(&path), "Node module source is read-only");
                let catalog =
                    crate::profile::profile_section_source_catalog(&self.path, "Proxy", None)
                        .map_err(|_| anyhow!("Node sources unavailable"))?;
                ensure!(
                    catalog
                        .sources
                        .iter()
                        .any(|source| source.path == path && !source.read_only),
                    "Node source is read-only or unavailable"
                );
                for protected in [Some(&self.cache_root), self.installed_dir.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    ensure!(
                        !protected
                            .canonicalize()
                            .ok()
                            .is_some_and(|root| path.starts_with(root)),
                        "Node source is protected"
                    );
                }
                let document = catalog
                    .documents
                    .into_iter()
                    .find(|document| document.path == path)
                    .context("Node source is missing")?;
                let source = match &mutation {
                    ProxyDraftMutation::Add { name, definition } => {
                        crate::profile::add_proxy_profile_entry(
                            &document.original,
                            name,
                            definition,
                        )
                    }
                    ProxyDraftMutation::Update {
                        line,
                        expected_raw_line,
                        definition,
                    } => crate::profile::update_proxy_profile_entry(
                        &document.original,
                        *line,
                        expected_raw_line,
                        definition,
                    ),
                    ProxyDraftMutation::Duplicate {
                        line,
                        expected_raw_line,
                        name,
                        definition,
                    } => crate::profile::duplicate_proxy_profile_entry(
                        &document.original,
                        *line,
                        expected_raw_line,
                        name,
                        definition,
                    ),
                }
                .map_err(|_| anyhow!("Invalid or stale node draft"))?;
                Ok(PlannedProxySaveDraft {
                    proxy_path: path.clone(),
                    mutation,
                    dependencies: vec![crate::profile::PolicyFileEdit {
                        path,
                        original: document.original,
                        source,
                    }],
                    sections: Vec::new(),
                    extra_fingerprints: Vec::new(),
                    extra_targets: Vec::new(),
                })
            }
            EditorProxySaveDraft::NamedTunnel {
                mut draft,
                original_name,
            } => {
                ensure!(
                    draft.profile_path.canonicalize()? == self.path.canonicalize()?,
                    "Node draft profile changed"
                );
                draft.installed_dir = self.installed_dir.clone();
                let path = draft.proxy_path.canonicalize()?;
                let mutation = draft.mutation.clone();
                let envelope = if let Some(original_name) = original_name {
                    plan_cached_copied_named_tunnel_proxy_edit(
                        &self.cache_root,
                        &self.binding,
                        draft,
                        &original_name,
                    )
                    .await?
                } else {
                    plan_cached_named_tunnel_proxy_edit(&self.cache_root, &self.binding, draft)
                        .await?
                };
                let plan = envelope.plan;
                Ok(PlannedProxySaveDraft {
                    proxy_path: path,
                    mutation,
                    dependencies: plan.documents,
                    sections: vec![crate::profile::LinkedProfileSection {
                        name: plan.section,
                        arg: Some(plan.name),
                    }],
                    extra_fingerprints: plan.fingerprints,
                    extra_targets: plan.source_targets,
                })
            }
        }
    }

    fn collect_proxy_keystore_fingerprints(
        &self,
        documents: &[crate::profile::PolicyFileEdit],
        extra_fingerprints: Vec<crate::file::management::ProfileFileFingerprint>,
        extra_targets: Vec<crate::profile_source_edit::ProfileSourceTarget>,
    ) -> Result<(
        Vec<crate::file::management::ProfileFileFingerprint>,
        Vec<crate::profile_source_edit::ProfileSourceTarget>,
    )> {
        use crate::profile_source_edit::ProfileSourceTarget;
        let mut fingerprints = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for document in documents {
            fingerprints.insert(
                document.path.clone(),
                crate::file::management::fingerprint(
                    &document.path,
                    Some(document.original.as_bytes()),
                )?,
            );
            targets.insert(
                document.path.clone(),
                ProfileSourceTarget {
                    path: document.path.clone(),
                    target: document.path.clone(),
                },
            );
        }
        for fingerprint in extra_fingerprints {
            fingerprints.insert(fingerprint.path.clone(), fingerprint);
        }
        for target in extra_targets {
            targets.insert(target.path.clone(), target);
        }
        for path in std::iter::once(&self.path).chain(&self.loaded.profile.expanded_includes) {
            if let Ok(target) = path.canonicalize()
                && fingerprints.contains_key(&target)
            {
                fingerprints.insert(
                    path.clone(),
                    crate::file::management::fingerprint(path, None)?,
                );
                targets.insert(
                    path.clone(),
                    ProfileSourceTarget {
                        path: path.clone(),
                        target,
                    },
                );
            }
        }
        Ok((
            fingerprints.into_values().collect(),
            targets.into_values().collect(),
        ))
    }

    /// Compose node, named tunnel and Keystore changes into one physical batch.
    /// This only plans: the native publisher must run the guard before writing,
    /// after validation and after reload, and restore the whole batch on failure.
    pub async fn plan_proxy_keystore_edit(
        &self,
        node: EditorProxySaveDraft,
        keystore: &EditorKeystoreDraft,
        acknowledge_shared_references: bool,
    ) -> Result<EditorProxyKeystoreEditPlan> {
        use crate::file::named_tunnel_editor::ProxyDraftMutation;
        ensure!(
            serde_json::to_vec(&node)?
                .len()
                .saturating_add(serde_json::to_vec(keystore)?.len())
                <= 4 * 1024 * 1024,
            "Editor save draft exceeds the input limit"
        );
        self.verify().await?;
        let PlannedProxySaveDraft {
            proxy_path,
            mutation,
            dependencies,
            sections,
            extra_fingerprints,
            extra_targets,
        } = self.plan_proxy_save_draft(node).await?;
        let original_node = dependencies
            .iter()
            .find(|document| document.path == proxy_path)
            .context("Node original is missing")?;
        let ordinal = if let ProxyDraftMutation::Update {
            line,
            expected_raw_line,
            ..
        } = &mutation
        {
            Some(
                crate::profile::proxy_profile_entries(&original_node.original)
                    .map_err(|_| anyhow!("Invalid node source"))?
                    .iter()
                    .position(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                    .context("Node draft row changed")?,
            )
        } else {
            None
        };
        let candidate = self
            .keystore_draft_candidate(keystore, &dependencies)
            .await?;
        let previous_errors = document_errors(&self.loaded.profile);
        ensure!(
            document_errors(&candidate.namespace.profile)
                .iter()
                .all(|error| previous_errors.contains(error)),
            "Editor save draft introduces invalid declarations or references"
        );
        let node_document = candidate
            .documents
            .iter()
            .find(|document| document.path == proxy_path)
            .context("Node candidate is missing")?;
        let entries = crate::profile::proxy_profile_entries(&node_document.source)
            .map_err(|_| anyhow!("Invalid node candidate"))?;
        let selected = if let Some(ordinal) = ordinal {
            entries.get(ordinal)
        } else {
            let name = match &mutation {
                ProxyDraftMutation::Add { name, .. }
                | ProxyDraftMutation::Duplicate { name, .. } => name,
                ProxyDraftMutation::Update { .. } => unreachable!(),
            };
            entries.iter().find(|entry| entry.name == *name)
        }
        .context("Node candidate row is missing")?;
        let shared_references = crate::profile::keystore_reference_changes(
            &self.loaded.profile,
            &candidate.namespace.profile,
        )
        .map_err(|_| anyhow!("Keystore references cannot be completely inspected"))?
        .into_iter()
        .filter(|reference| {
            !(reference.section == "Proxy"
                && reference.owner_name == selected.name
                && reference.line == selected.line
                && reference
                    .file
                    .as_ref()
                    .and_then(|path| path.canonicalize().ok())
                    .as_ref()
                    == Some(&proxy_path))
        })
        .collect();
        let (fingerprints, source_targets) = self.collect_proxy_keystore_fingerprints(
            &candidate.documents,
            extra_fingerprints,
            extra_targets,
        )?;
        let edited: Vec<_> = candidate
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| document.path.clone())
            .collect();
        let validation = serde_json::from_value(
            validate_cached_document_edit(
                &self.path,
                &self.cache_root,
                self.installed_dir.as_deref(),
                &edited,
                None,
                None,
            )
            .await?,
        )?;
        self.verify().await?;
        let plan = EditorProxyKeystoreEditPlan {
            profile_path: self.path.clone(),
            cache_dir: self.cache_root.clone(),
            installed_dir: self.installed_dir.clone(),
            namespace_binding: self.binding.clone(),
            documents: candidate.documents,
            fingerprints,
            source_targets,
            validation,
            sections,
            shared_references,
            acknowledge_shared_references,
        };
        crate::profile_source_edit::verify_profile_source_edit(
            &plan.documents,
            &plan.fingerprints,
            &plan.source_targets,
            crate::profile_source_edit::ProfileSourceEditPhase::Original,
        )?;
        Ok(plan)
    }

    /// Preview Keystore edits in this bound namespace without changing sources.
    pub async fn keystore_draft_profile(&self, draft: &EditorKeystoreDraft) -> Result<Profile> {
        Ok(self.keystore_draft_namespace(draft).await?.profile)
    }

    /// Return the bound physical originals and proposed Keystore edits without
    /// publishing. These snapshots are not publication approval: the publisher
    /// must guard identities, validate shared references and support rollback.
    pub async fn keystore_draft_documents(
        &self,
        draft: &EditorKeystoreDraft,
    ) -> Result<Vec<crate::profile::PolicyFileEdit>> {
        Ok(self.keystore_draft_candidate(draft, &[]).await?.documents)
    }

    /// Private editor payload: physical preconditions and the merged draft view.
    pub async fn read_keystore_draft(&self, draft: &EditorKeystoreDraft) -> Result<Value> {
        let candidate = self.keystore_draft_candidate(draft, &[]).await?;
        let source = crate::profile::profile_section_view_source(
            &candidate.namespace.profile,
            "Keystore",
            None,
            None,
        )
        .map_err(|_| anyhow!("Keystore draft view unavailable"))?;
        let result = serde_json::json!({"namespace_binding": self.binding, "documents": candidate.documents, "source": source});
        ensure!(
            serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
            "Keystore draft result exceeds the size limit"
        );
        self.verify().await?;
        Ok(result)
    }

    /// Build an immutable candidate without publishing, downloading or writing.
    /// Runtime/network validity and result publication remain the caller's job.
    pub(crate) async fn keystore_draft_namespace(
        &self,
        draft: &EditorKeystoreDraft,
    ) -> Result<remote_include::ProfileWithDocuments> {
        self.keystore_draft_namespace_with_documents(draft, &[])
            .await
    }

    async fn keystore_draft_namespace_with_documents(
        &self,
        draft: &EditorKeystoreDraft,
        dependencies: &[crate::profile::PolicyFileEdit],
    ) -> Result<remote_include::ProfileWithDocuments> {
        Ok(self
            .keystore_draft_candidate(draft, dependencies)
            .await?
            .namespace)
    }

    async fn keystore_draft_candidate(
        &self,
        draft: &EditorKeystoreDraft,
        dependencies: &[crate::profile::PolicyFileEdit],
    ) -> Result<EditorKeystoreCandidate> {
        self.bound_document_draft_candidate(Some(draft), dependencies)
            .await
    }

    async fn bound_document_draft_candidate(
        &self,
        draft: Option<&EditorKeystoreDraft>,
        dependencies: &[crate::profile::PolicyFileEdit],
    ) -> Result<EditorKeystoreCandidate> {
        self.keystore_graph_draft_candidate(draft, dependencies, &[])
            .await
    }

    fn prepare_keystore_graph_candidate(
        &self,
        cached: &CachedSources,
        draft: &EditorKeystoreDraft,
        dependencies: &[crate::profile::PolicyFileEdit],
        creations: &[crate::profile::PlannedLinkedSectionDocument],
    ) -> Result<EditorKeystoreCandidate> {
        let catalog =
            crate::profile::profile_section_source_catalog(&cached.root, "Keystore", None)
                .map_err(|_| anyhow!("Keystore sources unavailable"))?;
        let modules = resolved_module_paths(&cached.root, self.installed_dir.as_deref())?
            .into_iter()
            .map(|path| path.canonicalize())
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        let protected: Vec<_> = [
            Some(self.cache_root.as_path()),
            Some(cached.lease.root.as_path()),
            self.installed_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
        let editable: BTreeSet<_> = catalog
            .sources
            .into_iter()
            .filter(|source| {
                !source.read_only
                    && !modules.contains(&source.path)
                    && !protected.iter().any(|root| source.path.starts_with(root))
            })
            .map(|source| source.path)
            .collect();
        let originals = load_keystore_namespace_originals(cached, &modules)?;
        let remote: std::collections::HashMap<_, _> = cached
            .loaded
            .remote_documents
            .iter()
            .map(|(url, document)| {
                (
                    url.clone(),
                    crate::profile::RemoteIncludeDocument {
                        source: PathBuf::from(remote_cache::display_remote_resource(url)),
                        text: document.text.to_string(),
                    },
                )
            })
            .collect();
        let expand = |sources: &BTreeMap<PathBuf, String>| -> Result<Profile> {
            self.expand_keystore_candidate_profile(cached, sources, &remote, creations)
        };
        ensure!(
            serde_json::to_value(expand(&originals)?)?
                == serde_json::to_value(&self.loaded.profile)?,
            "Keystore namespace changed"
        );
        let mut edited = originals.clone();
        let mut baseline_sources = originals.clone();
        let mut dependency_paths = BTreeSet::new();
        for document in dependencies {
            let path = document.path.canonicalize()?;
            ensure!(
                dependency_paths.insert(path.clone())
                    && originals.get(&path) == Some(&document.original),
                "Dependency source is not bound or is repeated"
            );
            edited.insert(path, document.source.clone());
        }
        let mut creation_paths = BTreeSet::new();
        let mut creation_bytes = 0usize;
        for document in creations {
            creation_bytes = creation_bytes.saturating_add(document.source.len());
            ensure!(
                document.path.is_absolute()
                    && document.source.len() <= 8 * 1024 * 1024
                    && creation_bytes <= 32 * 1024 * 1024
                    && creation_paths.len() < 128
                    && creation_paths.insert(document.path.clone())
                    && std::fs::symlink_metadata(&document.path)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    && edited
                        .insert(document.path.clone(), document.source.clone())
                        .is_none(),
                "Keystore graph creation is unavailable or conflicts with bound sources"
            );
        }
        let mut selected = BTreeSet::new();
        for source in &draft.sources {
            ensure!(
                source.path.is_absolute() && std::fs::symlink_metadata(&source.path)?.is_file(),
                "Keystore draft requires a regular source"
            );
            let path = source.path.canonicalize()?;
            ensure!(
                editable.contains(&path) && selected.insert(path.clone()),
                "Keystore draft source is not editable or is repeated"
            );
            let text = edited
                .get_mut(&path)
                .context("Keystore source is not bound")?;
            ensure!(
                originals.get(&path) == Some(&source.original) && !source.mutations.is_empty(),
                "Keystore draft original changed"
            );
            let mut baseline = source.original.clone();
            for mutation in &source.mutations {
                apply_keystore_draft_mutation(&mut baseline, text, mutation)?;
            }
            baseline_sources.insert(path, baseline);
        }
        let rename_writable = if draft
            .steps
            .iter()
            .any(|step| matches!(step, EditorKeystoreDraftStep::Rename { .. }))
        {
            collect_keystore_rename_writable(cached, &modules, &protected)?
        } else {
            BTreeSet::new()
        };
        for step in &draft.steps {
            let path = match step {
                EditorKeystoreDraftStep::Mutation { path, .. }
                | EditorKeystoreDraftStep::Rename { path, .. } => path,
            };
            ensure!(
                path.is_absolute()
                    && path.as_os_str().as_encoded_bytes().len() <= 4096
                    && std::fs::symlink_metadata(path)?.is_file(),
                "Keystore step requires a regular local source"
            );
            let path = path.canonicalize()?;
            ensure!(
                editable.contains(&path),
                "Keystore step source is not editable"
            );
            match step {
                EditorKeystoreDraftStep::Mutation { mutation, .. } => {
                    apply_keystore_draft_mutation(
                        baseline_sources
                            .get_mut(&path)
                            .context("Keystore source is not bound")?,
                        edited
                            .get_mut(&path)
                            .context("Keystore source is not bound")?,
                        mutation,
                    )?;
                }
                EditorKeystoreDraftStep::Rename {
                    line,
                    expected_raw_line,
                    name,
                    ..
                } => {
                    let entries = bound_keystore_draft_entries(
                        baseline_sources
                            .get(&path)
                            .context("Keystore source is not bound")?,
                        edited.get(&path).context("Keystore source is not bound")?,
                    )?;
                    let (_, candidate) = entries
                        .iter()
                        .find(|(original, _)| {
                            original.line == *line && original.raw_line == *expected_raw_line
                        })
                        .context("Keystore rename row changed")?;
                    let rename = |texts: &mut BTreeMap<PathBuf, String>,
                                  line: usize,
                                  raw: &str|
                     -> Result<()> {
                        let profile = expand(texts)?;
                        let snapshots = texts
                            .iter()
                            .filter(|(path, _)| rename_writable.contains(*path))
                            .map(|(path, source)| (path.clone(), source.clone()))
                            .collect();
                        let plan = crate::profile::plan_resolved_file_entry_rename(
                            &profile, snapshots, &path, line, raw, name, true,
                        )
                        .map_err(|_| anyhow!("Invalid Keystore draft rename"))?;
                        for document in plan.documents {
                            texts.insert(document.path, document.source);
                        }
                        Ok(())
                    };
                    rename(&mut baseline_sources, *line, expected_raw_line)?;
                    rename(&mut edited, candidate.line, &candidate.raw_line)?;
                }
            }
        }
        let namespace = remote_include::ProfileWithDocuments {
            profile: expand(&edited)?,
            remote_documents: self.loaded.remote_documents.clone(),
            remote_resources: self.loaded.remote_resources.clone(),
        };
        let documents = originals
            .into_iter()
            .map(|(path, original)| crate::profile::PolicyFileEdit {
                source: edited
                    .remove(&path)
                    .expect("All original sources are retained"),
                path,
                original,
            })
            .collect();
        let new_documents = creations
            .iter()
            .map(|document| crate::profile::PlannedLinkedSectionDocument {
                origin: document.origin.clone(),
                path: document.path.clone(),
                source: edited
                    .remove(&document.path)
                    .expect("All graph creations are retained"),
            })
            .collect();
        Ok(EditorKeystoreCandidate {
            namespace,
            documents,
            new_documents,
        })
    }

    fn expand_keystore_candidate_profile(
        &self,
        cached: &CachedSources,
        sources: &BTreeMap<PathBuf, String>,
        remote: &std::collections::HashMap<String, crate::profile::RemoteIncludeDocument>,
        creations: &[crate::profile::PlannedLinkedSectionDocument],
    ) -> Result<Profile> {
        if creations
            .iter()
            .any(|document| sources.contains_key(&document.path))
        {
            let parsed = crate::profile::parse_planned_profile(
                &cached.root,
                &ParseOptions::default(),
                sources
                    .iter()
                    .map(|(path, text)| (path.clone(), text.clone()))
                    .collect(),
                remote.clone(),
            )?;
            return remote_include::apply_planned_modules(
                parsed,
                &cached.root,
                &ParseOptions::default(),
                self.installed_dir.as_deref(),
                sources,
            );
        }
        let parsed = crate::profile::parse_file_with_bound_sources(
            &cached.root,
            &ParseOptions::default(),
            sources
                .iter()
                .map(|(path, text)| (path.clone(), text.clone()))
                .collect(),
            remote.clone(),
        )?;
        remote_include::apply_loaded_modules(
            parsed,
            &cached.root,
            &ParseOptions::default(),
            self.installed_dir.as_deref(),
            Some(sources),
        )
    }

    pub(crate) async fn keystore_graph_draft_candidate(
        &self,
        draft: Option<&EditorKeystoreDraft>,
        dependencies: &[crate::profile::PolicyFileEdit],
        creations: &[crate::profile::PlannedLinkedSectionDocument],
    ) -> Result<EditorKeystoreCandidate> {
        let empty = EditorKeystoreDraft {
            expected_binding: self.binding.clone(),
            sources: Vec::new(),
            steps: Vec::new(),
        };
        let draft = if let Some(draft) = draft {
            draft.validate_input()?;
            draft
        } else {
            &empty
        };
        ensure!(
            draft.expected_binding == self.binding,
            "Editor Keystore draft binding changed"
        );
        let cached = load_cached_sources(
            &self.path,
            &self.cache_root,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        // Do not expose declaration names, key material, source paths or URLs.
        let candidate = self
            .prepare_keystore_graph_candidate(&cached, draft, dependencies, creations)
            .map_err(|_| {
                anyhow!("Keystore draft is unavailable; check editable sources and reload")
            })?;
        self.verify().await?;
        Ok(candidate)
    }

    pub(crate) fn installed_dir(&self) -> Option<&Path> {
        self.installed_dir.as_deref()
    }

    pub(crate) async fn named_tunnel_inline_draft_namespace(
        &self,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
        original_name: Option<String>,
        keystore: Option<&EditorKeystoreDraft>,
    ) -> Result<remote_include::ProfileWithDocuments> {
        let plan = match original_name {
            Some(original_name) => {
                plan_cached_copied_named_tunnel_proxy_edit(
                    &self.cache_root,
                    &self.binding,
                    draft,
                    &original_name,
                )
                .await?
            }
            None => {
                plan_cached_named_tunnel_proxy_edit(&self.cache_root, &self.binding, draft).await?
            }
        };
        if let Some(keystore) = keystore {
            verify_cached_named_tunnel_proxy_edit(&plan, None).await?;
            let namespace = self
                .keystore_draft_namespace_with_documents(keystore, &plan.plan.documents)
                .await?;
            verify_cached_named_tunnel_proxy_edit(&plan, None).await?;
            self.verify().await?;
            return Ok(namespace);
        }
        let root = self.loaded.profile.path.as_deref().unwrap_or(&self.path);
        let remote: std::collections::HashMap<_, _> = self
            .loaded
            .remote_documents
            .iter()
            .map(|(url, document)| {
                (
                    url.clone(),
                    crate::profile::RemoteIncludeDocument {
                        source: PathBuf::from(remote_cache::display_remote_resource(url)),
                        text: document.text.to_string(),
                    },
                )
            })
            .collect();
        let expand = |edited: bool| -> Result<Profile> {
            let sources = plan
                .plan
                .documents
                .iter()
                .map(|document| {
                    (
                        document.path.clone(),
                        if edited {
                            document.source.clone()
                        } else {
                            document.original.clone()
                        },
                    )
                })
                .collect();
            let parsed = crate::profile::parse_file_with_bound_sources(
                root,
                &ParseOptions::default(),
                sources,
                remote.clone(),
            )?;
            let modules = plan
                .plan
                .documents
                .iter()
                .map(|document| {
                    (
                        document.path.clone(),
                        if edited {
                            document.source.clone()
                        } else {
                            document.original.clone()
                        },
                    )
                })
                .collect();
            remote_include::apply_loaded_modules(
                parsed,
                root,
                &ParseOptions::default(),
                self.installed_dir.as_deref(),
                Some(&modules),
            )
        };
        ensure!(
            serde_json::to_value(expand(false)?)? == serde_json::to_value(&self.loaded.profile)?,
            "Editor dependency source namespace changed"
        );
        let namespace = remote_include::ProfileWithDocuments {
            profile: expand(true)?,
            remote_documents: self.loaded.remote_documents.clone(),
            remote_resources: self.loaded.remote_resources.clone(),
        };
        verify_cached_named_tunnel_proxy_edit(&plan, None).await?;
        self.verify().await?;
        Ok(namespace)
    }

    pub(crate) fn preview<'a>(
        &'a self,
        physical: &'a crate::runtime::dns::EditorPhysicalNetwork,
        override_namespace: Option<&'a remote_include::ProfileWithDocuments>,
    ) -> crate::runtime::snapshot::EditorPreview<'a> {
        crate::runtime::snapshot::EditorPreview {
            physical,
            namespace: override_namespace.unwrap_or(&self.loaded),
        }
    }

    pub(crate) fn matches_profile_snapshot(
        &self,
        snapshot_profile: &Profile,
        override_namespace: Option<&remote_include::ProfileWithDocuments>,
    ) -> Result<bool> {
        let expected = override_namespace.map_or(&self.loaded.profile, |ns| &ns.profile);
        Ok(serde_json::to_value(snapshot_profile)? == serde_json::to_value(expected)?)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Load an immutable namespace without downloading missing includes.
    /// The cache read lease is released before returning, so a network test
    /// cannot block resource updates. Revalidation detects subsequent changes.
    pub async fn load(
        path: &Path,
        cache_root: &Path,
        installed_dir: Option<&Path>,
        expected_binding: Option<&str>,
    ) -> Result<Self> {
        let path = std::path::absolute(path)?;
        let cache_root = std::path::absolute(cache_root)?;
        let installed_dir = installed_dir.map(std::path::absolute).transpose()?;
        let sources = load_cached_sources(
            &path,
            &cache_root,
            installed_dir.as_deref(),
            expected_binding,
        )
        .await?;
        Ok(Self {
            path,
            cache_root,
            installed_dir,
            loaded: sources.loaded,
            binding: sources.binding,
        })
    }

    /// The effective source namespace. Apply draft edits to a separate clone;
    /// never substitute an independently loaded profile for this namespace.
    pub fn profile(&self) -> &Profile {
        &self.loaded.profile
    }

    pub fn binding(&self) -> &str {
        &self.binding
    }

    fn writable_authorization_sources(
        &self,
        section: &str,
        arg: Option<&str>,
    ) -> Result<BTreeSet<PathBuf>> {
        let modules = resolved_module_paths(&self.path, self.installed_dir.as_deref())?
            .into_iter()
            .map(|path| path.canonicalize())
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        let protected: Vec<_> = [
            Some(self.cache_root.as_path()),
            self.installed_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
        let catalog = crate::profile::profile_section_source_catalog(&self.path, section, arg)
            .map_err(|_| anyhow!("Authorization source catalog is unavailable"))?;
        Ok(catalog
            .sources
            .into_iter()
            .filter(|source| {
                !source.read_only
                    && !modules.contains(&source.path)
                    && !protected.iter().any(|root| source.path.starts_with(root))
            })
            .map(|source| source.path)
            .collect())
    }

    pub(crate) async fn validate_tailscale_authorization_selected_source(
        &self,
        selected: &Path,
        definition: &crate::profile::ProxyDefinition,
    ) -> Result<String> {
        self.verify().await?;
        ensure!(
            definition.protocol.eq_ignore_ascii_case("tailscale"),
            "Authorization requires a Tailscale draft"
        );
        let name = crate::profile::proxy_editor_presentation(definition)
            .and_then(|presentation| presentation.effective_section_name)
            .context("Authorization section is missing")?;
        let selected = selected
            .canonicalize()
            .map_err(|_| anyhow!("Authorization source is unavailable"))?;
        ensure!(
            self.writable_authorization_sources("Proxy", None)?
                .contains(&selected),
            "Authorization node source is read-only or unrelated"
        );
        Ok(name)
    }

    pub(crate) async fn validate_tailscale_authorization_inline_source(
        &self,
        name: &str,
        candidate: &Profile,
    ) -> Result<()> {
        let tunnel_sources = self.writable_authorization_sources("Tailscale", Some(name))?;
        let mut found = false;
        for section in candidate
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name))
        {
            found = true;
            for origin in section
                .file
                .iter()
                .chain(section.entries.iter().filter_map(|entry| entry.file()))
            {
                ensure!(
                    !remote_cache::looks_like_url(&origin.to_string_lossy()),
                    "Authorization tunnel source is read-only"
                );
                let origin = origin
                    .canonicalize()
                    .map_err(|_| anyhow!("Authorization tunnel source is unavailable"))?;
                ensure!(
                    tunnel_sources.contains(&origin),
                    "Authorization tunnel source is read-only or unrelated"
                );
            }
            ensure!(
                section.file.is_some(),
                "Authorization tunnel has no owned source"
            );
        }
        ensure!(found, "Authorization tunnel is unavailable");
        self.verify().await
    }

    /// Recheck physical sources, module selection and current cache generation.
    /// This detects boundary changes, not an atomic transaction with execution.
    pub async fn verify(&self) -> Result<()> {
        load_cached_sources(
            &self.path,
            &self.cache_root,
            self.installed_dir.as_deref(),
            Some(&self.binding),
        )
        .await?;
        Ok(())
    }
}

struct PlannedProxySaveDraft {
    proxy_path: PathBuf,
    mutation: crate::file::named_tunnel_editor::ProxyDraftMutation,
    dependencies: Vec<crate::profile::PolicyFileEdit>,
    sections: Vec<crate::profile::LinkedProfileSection>,
    extra_fingerprints: Vec<crate::file::management::ProfileFileFingerprint>,
    extra_targets: Vec<crate::profile_source_edit::ProfileSourceTarget>,
}

fn load_keystore_namespace_originals(
    cached: &CachedSources,
    modules: &BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, String>> {
    let mut paths = BTreeSet::from([cached.root.clone()]);
    paths.extend(cached.loaded.profile.expanded_includes.iter().cloned());
    paths.extend(modules.iter().cloned());
    for section in &cached.loaded.profile.sections {
        paths.extend(section.file.iter().cloned());
        paths.extend(
            section
                .entries
                .iter()
                .filter_map(|entry| entry.file().cloned()),
        );
    }
    paths.remove(Path::new("<string>"));
    ensure!(paths.len() <= 256, "Too many Keystore namespace sources");
    let mut originals = BTreeMap::new();
    let mut total = 0usize;
    for path in paths {
        if remote_cache::looks_like_url(&path.to_string_lossy()) {
            continue;
        }
        let bytes = spike_profile_files::read::read_file(&path)?;
        total = total
            .checked_add(bytes.len())
            .context("Keystore source size overflow")?;
        ensure!(
            total <= 64 * 1024 * 1024,
            "Keystore namespace exceeds the size limit"
        );
        let text = String::from_utf8(bytes)?;
        let path = path.canonicalize()?;
        if let Some(previous) = originals.insert(path, text.clone()) {
            ensure!(previous == text, "Keystore source changed");
        }
    }
    Ok(originals)
}

fn collect_keystore_rename_writable(
    cached: &CachedSources,
    modules: &BTreeSet<PathBuf>,
    protected: &[PathBuf],
) -> Result<BTreeSet<PathBuf>> {
    let mut readonly = modules.clone();
    let mut rename_writable = BTreeSet::new();
    for section in ["Keystore", "Proxy", "MITM"] {
        let catalog = crate::profile::profile_section_source_catalog(&cached.root, section, None)
            .map_err(|_| anyhow!("Keystore rename sources unavailable"))?;
        readonly.extend(
            catalog
                .sources
                .into_iter()
                .filter(|source| source.read_only)
                .map(|source| source.path),
        );
        rename_writable.extend(catalog.documents.into_iter().map(|document| document.path));
    }
    rename_writable.retain(|path| {
        !readonly.contains(path) && !protected.iter().any(|root| path.starts_with(root))
    });
    Ok(rename_writable)
}

#[cfg(test)]
impl EditorTestSources {
    pub(super) fn loaded(&self) -> &remote_include::ProfileWithDocuments {
        &self.loaded
    }

    pub(super) async fn keystore_draft_candidate_for_test(
        &self,
        draft: &EditorKeystoreDraft,
        dependencies: &[crate::profile::PolicyFileEdit],
    ) -> Result<EditorKeystoreCandidate> {
        self.keystore_draft_candidate(draft, dependencies).await
    }
}
