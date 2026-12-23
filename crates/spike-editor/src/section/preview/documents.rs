use super::core::*;
use crate::profile::Profile;
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(serde::Deserialize)]
pub struct CachedEntryRenameRequest {
    pub path: PathBuf,
    pub source_path: PathBuf,
    pub line: usize,
    pub expected_raw_line: String,
    pub name: String,
    #[serde(default)]
    pub keystore: bool,
    pub expected_binding: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct CachedEntryDeleteRequest {
    pub path: PathBuf,
    pub source_path: PathBuf,
    pub line: usize,
    pub expected_raw_line: String,
    pub expected_binding: Option<String>,
}

struct CachedEntrySelection<'a> {
    path: &'a Path,
    source_path: &'a Path,
    expected_binding: Option<&'a str>,
    keystore: bool,
}

/// Prepare local edits using a pinned cache namespace, without fetching or writing.
pub async fn plan_cached_file_entry_rename(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedEntryRenameRequest,
) -> Result<Value> {
    let selection = CachedEntrySelection {
        path: &request.path,
        source_path: &request.source_path,
        expected_binding: request.expected_binding.as_deref(),
        keystore: request.keystore,
    };
    plan_cached_file_entry_edit(
        cache_root,
        installed_dir,
        &selection,
        "Rename",
        |profile, documents, selected| {
            crate::profile::plan_resolved_file_entry_rename(
                profile,
                documents,
                selected,
                request.line,
                &request.expected_raw_line,
                &request.name,
                request.keystore,
            )
        },
    )
    .await
}

/// Plan deletion of one writable declaration against the entire cache namespace.
pub async fn plan_cached_file_policy_delete(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedEntryDeleteRequest,
) -> Result<Value> {
    let selection = CachedEntrySelection {
        path: &request.path,
        source_path: &request.source_path,
        expected_binding: request.expected_binding.as_deref(),
        keystore: false,
    };
    plan_cached_file_entry_edit(
        cache_root,
        installed_dir,
        &selection,
        "Delete",
        |profile, documents, selected| {
            crate::profile::plan_resolved_file_policy_delete(
                profile,
                documents,
                selected,
                request.line,
                &request.expected_raw_line,
            )
        },
    )
    .await
}

fn prepare_cached_file_entry_edit(
    cached: &CachedSources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedEntrySelection<'_>,
    planner: impl FnOnce(
        &Profile,
        BTreeMap<PathBuf, String>,
        &Path,
    ) -> std::result::Result<crate::profile::PolicyFileRenamePlan, String>,
) -> Result<Value> {
    ensure!(
        std::fs::symlink_metadata(request.source_path)?.is_file(),
        "Entry edit requires a regular local source file"
    );
    let selected = request.source_path.canonicalize()?;
    let sections: &[&str] = if request.keystore {
        &["Keystore", "Proxy", "MITM"]
    } else {
        &["Proxy", "Proxy Group", "Rule", "Port Forwarding", "Ponte"]
    };
    let mut documents = BTreeMap::new();
    let mut readonly = resolved_module_paths(&cached.root, installed_dir)?
        .into_iter()
        .map(|path| path.canonicalize())
        .collect::<std::io::Result<BTreeSet<_>>>()?;
    let external_sources = !readonly.is_empty() || !cached.loaded.remote_documents.is_empty();
    for section in sections {
        let catalog = crate::profile::profile_section_source_catalog(&cached.root, section, None)
            .map_err(|error| anyhow::anyhow!(error))?;
        readonly.extend(
            catalog
                .sources
                .into_iter()
                .filter(|source| source.read_only)
                .map(|source| source.path),
        );
        for document in catalog.documents {
            if let Some(previous) = documents.insert(document.path, document.original.clone()) {
                ensure!(previous == document.original, "Entry edit sources changed");
            }
        }
    }
    let protected: Vec<_> = [
        Some(cache_root),
        Some(cached.lease.root.as_path()),
        installed_dir,
    ]
    .into_iter()
    .flatten()
    .filter_map(|path| path.canonicalize().ok())
    .collect();
    documents.retain(|path, _| {
        !readonly.contains(path)
            && !protected
                .iter()
                .any(|directory| path.starts_with(directory))
    });
    ensure!(
        documents.contains_key(&selected),
        "Selected entry source is read-only or unrelated"
    );
    let plan = planner(&cached.loaded.profile, documents, &selected)
        .map_err(|error| anyhow::anyhow!(error))?;
    let mut result = serde_json::to_value(plan)?;
    if external_sources {
        result["external_references"] = true.into();
    }
    result["namespace_binding"] = cached.binding.clone().into();
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Cached entry edit plan exceeds the size limit"
    );
    Ok(result)
}

async fn plan_cached_file_entry_edit(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedEntrySelection<'_>,
    operation: &str,
    planner: impl FnOnce(
        &Profile,
        BTreeMap<PathBuf, String>,
        &Path,
    ) -> std::result::Result<crate::profile::PolicyFileRenamePlan, String>,
) -> Result<Value> {
    let cached = load_cached_sources(
        request.path,
        cache_root,
        installed_dir,
        request.expected_binding,
    )
    .await?;
    // Parser/planner failures may contain private declaration names or URLs.
    let result = prepare_cached_file_entry_edit(&cached, cache_root, installed_dir, request, planner)
        .map_err(|_| anyhow::anyhow!(
            "{operation} is unavailable: check the source, name conflicts, and read-only references; reload the sources"
        ))?;
    load_cached_sources(
        request.path,
        cache_root,
        installed_dir,
        Some(&cached.binding),
    )
    .await?;
    Ok(result)
}

/// Verify all locally available sources and return a reusable namespace binding.
/// This does not fetch, write cache entries, or activate a runtime.
/// Summary counts include expanded sources and modules, not rule-set contents
/// or evaluated platform conditions.
pub async fn validate_cached_document(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
) -> Result<Value> {
    let options = document_options();
    let cached =
        load_cached_sources_with(path, cache_root, installed_dir, expected_binding, &options)
            .await?;
    let invalid = document_errors(&cached.loaded.profile).len();
    if invalid > 0 {
        return Err(spike_core::runtime::user_error::UserError::new(
            &spike_core::runtime::user_error::codes::EDITOR_DOCUMENT_INVALID,
        )
        .arg("count", invalid)
        .into());
    }
    load_cached_sources_with(
        path,
        cache_root,
        installed_dir,
        Some(&cached.binding),
        &options,
    )
    .await?;
    let rule_count = cached
        .loaded
        .profile
        .sections_named("Rule")
        .flat_map(|section| &section.entries)
        .filter(|entry| matches!(entry, crate::profile::Entry::List { .. }))
        .count();
    let proxy_count = cached.loaded.profile.proxy_names().len();
    Ok(serde_json::json!({"valid": true, "binding": cached.binding,
        "environment_binding": cached.environment_binding(),
        "summary": {"rule_declarations": rule_count, "proxies": proxy_count}}))
}

/// Guard a native source transaction while allowing only its declared local writes.
/// The caller still owns file identity checks, publication, and rollback.
pub async fn validate_cached_document_edit(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    edited_paths: &[PathBuf],
    expected_guard: Option<&str>,
    allowed_error_ids: Option<&[String]>,
) -> Result<Value> {
    validate_cached_document_edit_with_guard(
        path,
        cache_root,
        installed_dir,
        edited_paths,
        expected_guard,
        allowed_error_ids,
        CachedEditGuardKind::Generation,
    )
    .await
}

fn collect_edited_local_paths(
    cached: &CachedSources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    edited_paths: &[PathBuf],
) -> Result<BTreeSet<PathBuf>> {
    let mut local_documents = BTreeSet::from([cached.root.clone()]);
    local_documents.extend(cached.loaded.profile.expanded_includes.iter().cloned());
    for section in &cached.loaded.profile.sections {
        local_documents.extend(section.file.iter().cloned());
        local_documents.extend(
            section
                .entries
                .iter()
                .filter_map(|entry| entry.file().cloned()),
        );
    }
    let local_documents: BTreeSet<_> = local_documents
        .into_iter()
        .filter(|origin| !remote_cache::looks_like_url(&origin.to_string_lossy()))
        .filter_map(|origin| origin.canonicalize().ok())
        .collect();
    let protected: Vec<_> = [
        Some(cache_root),
        Some(cached.lease.root.as_path()),
        installed_dir,
    ]
    .into_iter()
    .flatten()
    .filter_map(|directory| directory.canonicalize().ok())
    .collect();
    let mut edited = BTreeSet::new();
    for path in edited_paths {
        ensure!(
            std::fs::symlink_metadata(path)?.is_file(),
            "Cached edits require regular local source files"
        );
        let canonical = path.canonicalize()?;
        ensure!(
            local_documents.contains(&canonical)
                && !protected
                    .iter()
                    .any(|directory| canonical.starts_with(directory)),
            "Cached edits cannot exclude unrelated or protected sources"
        );
        edited.insert(canonical);
    }
    Ok(edited)
}

fn compute_edit_guard_bindings(
    cached: &CachedSources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    edited: &BTreeSet<PathBuf>,
) -> Result<(String, String)> {
    let inputs = input_fingerprints(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
    )
    .map_err(|_| anyhow::anyhow!("Cached configuration sources changed; reload the sources"))?;
    let guarded_inputs: BTreeMap<_, _> = inputs
        .into_iter()
        .map(|(origin, fingerprint)| {
            let excluded = !remote_cache::looks_like_url(&origin.to_string_lossy())
                && !origin.to_string_lossy().starts_with("ruleset:")
                && origin
                    .canonicalize()
                    .is_ok_and(|path| edited.contains(&path));
            (origin, (!excluded).then_some(fingerprint))
        })
        .collect();
    let mut digest = Sha256::new();
    digest.update(b"cached-document-edit-v1");
    digest.update(cached.root.as_os_str().as_encoded_bytes());
    digest.update(cached.environment_binding().as_bytes());
    digest.update(serde_json::to_vec(edited)?);
    digest.update(serde_json::to_vec(&guarded_inputs)?);
    let guard_binding = hex::encode(digest.finalize());
    let mut publication_inputs = input_fingerprints_with_scope(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
        BTreeSet::new(),
        true,
    )?;
    for (origin, value) in &mut publication_inputs {
        if guarded_inputs.get(origin).is_some_and(Option::is_none) {
            value.clear();
        }
    }
    let mut publication = Sha256::new();
    publication.update(b"cached-document-publication-v1");
    publication.update(cached.root.as_os_str().as_encoded_bytes());
    publication.update(cache_root.as_os_str().as_encoded_bytes());
    publication.update(serde_json::to_vec(
        &installed_dir
            .map(|dir| optional_fingerprint(&dir.join("index.json")))
            .transpose()?,
    )?);
    publication.update(serde_json::to_vec(edited)?);
    publication.update(serde_json::to_vec(&publication_inputs)?);
    let publication_guard_binding = hex::encode(publication.finalize());
    Ok((guard_binding, publication_guard_binding))
}

pub(super) async fn validate_cached_document_edit_with_guard(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    edited_paths: &[PathBuf],
    expected_guard: Option<&str>,
    allowed_error_ids: Option<&[String]>,
    kind: CachedEditGuardKind,
) -> Result<Value> {
    ensure!(
        expected_guard.is_some() == allowed_error_ids.is_some(),
        "Cached edit guard and previous errors must be supplied together"
    );
    ensure!(
        edited_paths.len() <= 256,
        "Cached edit exceeds the source limit"
    );
    let options = document_options();
    let cached = load_cached_sources_with(path, cache_root, installed_dir, None, &options).await?;
    let edited = collect_edited_local_paths(&cached, cache_root, installed_dir, edited_paths)?;
    let (guard_binding, publication_guard_binding) =
        compute_edit_guard_bindings(&cached, cache_root, installed_dir, &edited)?;
    let selected_guard = match kind {
        CachedEditGuardKind::Generation => &guard_binding,
        CachedEditGuardKind::Publication => &publication_guard_binding,
    };
    ensure!(
        expected_guard.is_none_or(|expected| expected == selected_guard),
        "Cached configuration dependencies changed; reload the sources"
    );
    let error_ids: BTreeSet<String> = document_errors(&cached.loaded.profile)
        .into_iter()
        .map(|error| {
            let mut digest = Sha256::new();
            digest.update(b"cached-document-error-v1");
            digest.update(error.as_bytes());
            hex::encode(digest.finalize())
        })
        .collect();
    ensure!(
        allowed_error_ids.is_none_or(|previous| error_ids.iter().all(|id| previous.contains(id))),
        "Cached edit introduces invalid declarations or references"
    );
    load_cached_sources_with(
        path,
        cache_root,
        installed_dir,
        Some(&cached.binding),
        &options,
    )
    .await?;
    Ok(
        serde_json::json!({"binding": cached.binding, "guard_binding": guard_binding, "publication_guard_binding": publication_guard_binding,
        "error_ids": error_ids}),
    )
}

/// Fingerprint resource expansion errors without exposing source diagnostics.
/// Uses the same bound, cache-only namespace as section editing.
pub async fn rule_resource_error_ids(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<Value> {
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
    let options = resource_expand_options(&cached, installed_dir, &[]).await?;
    let mut errors = BTreeSet::new();
    for report in resource_expansions(&cached.loaded.profile, &cached.root, &options) {
        ensure!(
            report
                .remote_refs
                .iter()
                .all(|reference| options.remote_texts.contains_key(reference)),
            "Rule resource cache is unavailable"
        );
        for diagnostic in report.diagnostics {
            if diagnostic.severity == crate::profile::Severity::Error {
                let mut digest = Sha256::new();
                digest.update(b"editor-rule-resource-error-v1");
                digest.update(diagnostic.message.as_bytes());
                errors.insert(hex::encode(digest.finalize()));
            }
        }
    }
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(serde_json::json!({"error_ids": errors}))
}

async fn validate_cached_section_inner(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
    section: &str,
    arg: Option<&str>,
) -> Result<()> {
    let profile = &cached.loaded.profile;
    if !matches!(section, "WireGuard" | "Tailscale" | "Ruleset") {
        ensure!(
            arg.is_none(),
            "This configuration section cannot have a name"
        );
    }
    match section {
        "WireGuard" => {
            crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_profile(
                profile,
                arg.context("WireGuard section name is required")?,
            )?
        }
        "Tailscale" => crate::file::tailscale_editor::validate_tailscale_editor_profile(
            profile,
            arg.context("Tailscale section name is required")?,
        )?,
        "MTProto" => crate::section::mtproto::validate_mtproto_editor_profile(profile)?,
        "Testing" => {
            crate::profile::validate_testing_editor_profile(profile).map_err(anyhow::Error::msg)?
        }
        "DHCP" => {
            crate::profile::validate_dhcp_editor_profile(profile).map_err(anyhow::Error::msg)?
        }
        "Snell Server" => crate::profile::validate_snell_server_editor_profile(profile)
            .map_err(anyhow::Error::msg)?,
        "Ponte" => {
            crate::profile::validate_ponte_editor_profile(profile).map_err(anyhow::Error::msg)?
        }
        "Ruleset" => {
            let options = resource_expand_options(cached, installed_dir, &[]).await?;
            let name = arg.context("Ruleset section name is required")?;
            let expansion = crate::profile::expand_set_reference(
                profile,
                "RULE-SET",
                name,
                0,
                Some(&cached.root),
                &options,
            );
            ensure!(
                expansion
                    .remote_refs
                    .iter()
                    .all(|url| options.remote_texts.contains_key(url)),
                "Ruleset member cache is unavailable"
            );
            crate::profile::validate_ruleset_profile(profile, &cached.root, name, &options)
                .map_err(anyhow::Error::msg)?;
        }
        _ => anyhow::bail!("Unsupported cached section validation"),
    }
    Ok(())
}

/// Apply the same section-specific checks as local editor saves to a cached namespace.
pub async fn validate_cached_section(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    section: &str,
    arg: Option<&str>,
    expected_binding: Option<&str>,
) -> Result<Value> {
    let cached = load_cached_sources(path, cache_root, installed_dir, expected_binding).await?;
    validate_cached_section_inner(&cached, installed_dir, section, arg)
        .await
        .map_err(|_| anyhow::anyhow!("Cached section configuration is invalid"))?;
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(serde_json::json!({"valid": true, "binding": cached.binding}))
}

fn verify_linked_document_sources(
    original: (&Path, &Path, &str),
    candidate: (&Path, &Path, &str),
) -> Result<()> {
    for (path, canonical, expected) in [original, candidate] {
        ensure!(
            std::fs::symlink_metadata(path)?.is_file()
                && spike_profile_files::read::read_file(path)? == expected.as_bytes()
                && path.canonicalize()? == canonical,
            "Linked configuration sources changed; reopen the conversion"
        );
    }
    Ok(())
}

fn resolve_managed_upstream_url(original_source: &str) -> Result<String> {
    let profile = crate::profile::parse_physical_str(original_source)
        .map_err(|_| anyhow::anyhow!("Original configuration is invalid"))?;
    let managed = crate::profile::ManagedConfig::from_profile(&profile)
        .ok()
        .flatten()
        .context("Original configuration is not managed")?;
    crate::profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow::anyhow!("Original managed upstream is invalid"))
}

/// Initialize an upstream cache for a newly created, owned managed editing layer.
/// Cache publication is separate from the caller's native file transaction.
pub async fn initialize_managed_linked_document(
    original_path: &Path,
    original_source: &str,
    candidate_path: &Path,
    selected: &[crate::profile::LinkedProfileSection],
    editable: &[crate::profile::LinkedProfileSection],
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<Value> {
    let source =
        crate::profile::linked_managed_profile_edit_copy(original_source, selected, editable)
            .map_err(anyhow::Error::msg)?;
    let original = original_path
        .canonicalize()
        .context("Original configuration is unavailable")?;
    let candidate = candidate_path
        .canonicalize()
        .context("Linked configuration is unavailable")?;
    ensure!(
        original != candidate && original.parent() == candidate.parent(),
        "Linked configuration requires a distinct file in the original folder"
    );
    let verify = || {
        verify_linked_document_sources(
            (original_path, &original, original_source),
            (candidate_path, &candidate, source.as_str()),
        )
    };
    verify()?;
    if selected.is_empty() {
        let checked = validate_cached_document(&candidate, cache_root, installed_dir, None).await?;
        verify()?;
        return Ok(checked);
    }
    let upstream_url = resolve_managed_upstream_url(original_source)?;
    let current = CacheRead::open(cache_root).await?;
    let existing = remote_cache::cache_file(&current.root, "include", &upstream_url);
    match std::fs::symlink_metadata(&existing) {
        Ok(_) => {
            let checked =
                validate_cached_document(&candidate, cache_root, installed_dir, None).await?;
            verify()?;
            return Ok(checked);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => anyhow::bail!("Linked upstream cache is unavailable"),
    }
    drop(current);
    let generation =
        crate::runtime::provider::cache_generation::CacheGeneration::begin(cache_root).await?;
    verify()?;
    let target = remote_cache::cache_file(generation.directory(), "include", &upstream_url);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            let checked =
                validate_cached_document(&candidate, cache_root, installed_dir, None).await?;
            verify()?;
            return Ok(checked);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(target.parent().context("Linked cache has no parent")?)?;
            remote_cache::write_cache_atomic(&target, original_source.as_bytes())?;
            let file = std::fs::File::options().write(true).open(&target)?;
            file.set_modified(std::fs::metadata(original_path)?.modified()?)?;
            file.sync_all()?;
        }
        Err(_) => anyhow::bail!("Linked upstream cache is unavailable"),
    }
    let checked =
        validate_cached_document(&candidate, generation.directory(), installed_dir, None).await?;
    verify()?;
    generation.prepare_commit()?;
    validate_cached_document(
        &candidate,
        generation.directory(),
        installed_dir,
        checked["binding"].as_str(),
    )
    .await?;
    verify()?;
    generation.commit()?;
    Ok(checked)
}

/// Preview an arbitrary profile using only locally available documents. The
/// binding identifies the projection's inputs, not a loaded runtime revision.
pub async fn read_cached_section_view(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    section: &str,
    arg: Option<&str>,
    expected_binding: Option<&str>,
) -> Result<Value> {
    validate_editor_section(section, arg)?;
    let cached = load_cached_sources(path, cache_root, installed_dir, expected_binding).await?;
    let mut view = crate::section::view::loaded_section_view(
        &cached.loaded.profile,
        &cached.root,
        0,
        section,
        arg,
        &cached.loaded.remote_documents,
    )?;
    view["kind"] = "cached".into();
    view["revision"] = Value::Null;
    view["binding"] = cached.binding.into();
    ensure!(
        serde_json::to_vec(&view)?.len() <= 60 * 1024 * 1024,
        "Cached section view exceeds the size limit"
    );
    Ok(view)
}

pub async fn read_cached_source_document(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    section: &str,
    arg: Option<&str>,
    source_id: &str,
    expected_binding: &str,
) -> Result<Value> {
    validate_editor_section(section, arg)?;
    let cached =
        load_cached_sources(path, cache_root, installed_dir, Some(expected_binding)).await?;
    let mut view = crate::section::view::source_document_view(
        &cached.loaded.profile,
        &cached.root,
        None,
        &cached.loaded.remote_documents,
        section,
        arg,
        source_id,
    )?;
    view["binding"] = cached.binding.into();
    ensure!(
        serde_json::to_vec(&view)?.len() <= 60 * 1024 * 1024,
        "Source document exceeds the size limit"
    );
    Ok(view)
}

pub async fn read_cached_named_section_names(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    section: &str,
    expected_binding: Option<&str>,
) -> Result<Value> {
    crate::profile::profile_named_section_names(&empty_profile(), section)
        .map_err(anyhow::Error::msg)?;
    let cached = load_cached_sources(path, cache_root, installed_dir, expected_binding).await?;
    let inventory = crate::section::view::named_section_inventory(
        &cached.loaded.profile,
        &cached.root,
        section,
    )?;
    Ok(
        serde_json::json!({ "kind": "cached", "profile_path": cached.root,
        "revision": null, "binding": cached.binding, "section": section,
        "names": inventory["names"], "items": inventory["items"] }),
    )
}

pub async fn read_cached_editable_rule_resource(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    request: &crate::section::domain_set::NestedRuleResourceReadRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.declaration.path,
        cache_root,
        installed_dir,
        expected_binding,
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let document = crate::section::domain_set::read_bound_rule_resource(&bound, request)?;
    load_cached_sources(
        &cached.root,
        cache_root,
        installed_dir,
        Some(&cached.binding),
    )
    .await?;
    let mut result = serde_json::to_value(document)?;
    result["namespace_binding"] = cached.binding.into();
    Ok(result)
}

pub async fn read_cached_rule_resource_sources(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: &str,
    request: &crate::section::domain_set::RuleResourceSourceRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.declaration.path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let sources = crate::section::domain_set::read_bound_rule_resource_sources(&bound, request)?;
    load_cached_sources(
        &cached.root,
        cache_root,
        installed_dir,
        Some(&cached.binding),
    )
    .await?;
    Ok(serde_json::to_value(sources)?)
}

pub async fn plan_cached_rule_resource_edit(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: &str,
    request: &crate::section::domain_set::NestedRuleResourceEditRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.navigation.declaration.path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let document =
        crate::section::domain_set::read_bound_rule_resource(&bound, &request.navigation)?;
    let plan = crate::section::domain_set::plan_bound_rule_resource_edit(&bound, request)?;
    let candidate = crate::section::domain_set::bound_resource_candidate(
        &bound,
        &request.navigation.declaration,
        &plan.documents,
    )?;
    let options = resource_expand_options(&cached, installed_dir, &plan.documents).await?;
    validate_resource_namespace(
        &candidate,
        &cached.root,
        document.document.ruleset_name.as_deref(),
        &options,
    )?;
    load_cached_sources(
        &cached.root,
        cache_root,
        installed_dir,
        Some(&cached.binding),
    )
    .await?;
    let mut result = serde_json::to_value(plan)?;
    result["source_environment_binding"] = cached.environment_binding().into();
    result["ruleset_name"] = serde_json::to_value(document.document.ruleset_name)?;
    Ok(result)
}

fn verify_rule_resource_documents(documents: &[crate::profile::PolicyFileEdit]) -> Result<()> {
    for document in documents {
        ensure!(
            spike_profile_files::read::read_rule_resource_file(&document.path)?
                == document.source.as_bytes(),
            "Resource editor sources changed; reopen the editor"
        );
    }
    Ok(())
}

pub async fn validate_cached_rule_resource_changes(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    environment_binding: &str,
    documents: &[crate::profile::PolicyFileEdit],
    ruleset_name: Option<&str>,
) -> Result<()> {
    ensure!(
        !documents.is_empty() && documents.len() <= 512,
        "Invalid resource editor source plan"
    );
    verify_rule_resource_documents(documents)?;
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
    ensure!(
        cached.environment_binding() == environment_binding,
        "Resource editor sources changed; reopen the editor"
    );
    let options = resource_expand_options(&cached, installed_dir, documents).await?;
    validate_resource_namespace(&cached.loaded.profile, path, ruleset_name, &options)?;
    verify_rule_resource_documents(documents)?;
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(())
}

pub async fn read_cached_rule_resource(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: &str,
    request: &crate::RuleResourceViewRequest,
) -> Result<crate::RuleResourceDocument> {
    let cached =
        load_cached_sources(path, cache_root, installed_dir, Some(expected_binding)).await?;
    let read = |value: String| read_cached_rule_text(&cached, value);
    let document = crate::section::domain_set::read_snapshot_rule_resource(
        &cached.loaded.profile,
        request,
        read,
    )
    .await?;
    // Selected descendants may not occur directly in the profile's resource
    // inventory. Re-read their complete chain before publishing the result.
    let verified = crate::section::domain_set::read_snapshot_rule_resource(
        &cached.loaded.profile,
        request,
        read,
    )
    .await?;
    ensure!(
        document.binding == verified.binding,
        "parent rule resource changed; reopen the editor"
    );
    // Recheck all inputs and the published generation after the bounded read.
    load_cached_sources(path, cache_root, installed_dir, Some(expected_binding)).await?;
    Ok(document)
}

/// Cross from a revalidated physical resource chain into an owned cache view.
/// Local ancestors remain editable; the returned descendant is always read-only.
pub async fn read_cached_local_rule_resource(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    request: &crate::LocalRuleResourceSnapshotRequest,
) -> Result<crate::LocalRuleResourceSnapshotDocument> {
    read_cached_resolved_local_rule_resource(
        cache_root,
        installed_dir,
        expected_binding,
        None,
        request,
    )
    .await
}

pub async fn read_cached_resolved_local_rule_resource(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    namespace_binding: Option<&str>,
    request: &crate::LocalRuleResourceSnapshotRequest,
) -> Result<crate::LocalRuleResourceSnapshotDocument> {
    use crate::section::domain_set::{
        follow_snapshot_rule_resource, local_remote_reference_with_namespace,
    };
    let mut navigation = request.navigation.clone();
    navigation.declaration.installed_dir = installed_dir.map(Path::to_path_buf);
    let request = crate::LocalRuleResourceSnapshotRequest {
        navigation,
        selections: request.selections.clone(),
    };
    let path = &request.navigation.declaration.path;
    let cached = load_cached_sources(path, cache_root, installed_dir, namespace_binding).await?;
    let bound = namespace_binding
        .map(|_| resource_namespace(&cached, installed_dir))
        .transpose()?;
    let local = local_remote_reference_with_namespace(&request, bound.as_ref())?;
    let inputs = input_fingerprints_with_resources(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
        BTreeSet::from([local.reference.1.clone()]),
    )?;
    let mut digest = Sha256::new();
    digest.update(local.binding.as_bytes());
    digest.update(cached.binding.as_bytes());
    digest.update(serde_json::to_vec(&inputs)?);
    let binding = hex::encode(digest.finalize());
    ensure!(
        expected_binding.is_none_or(|expected| expected == binding),
        "Cached configuration sources changed; reload the sources"
    );
    let document = follow_snapshot_rule_resource(
        &cached.loaded.profile,
        &local.view,
        local.reference.clone(),
        Some(&binding),
        |value| read_cached_rule_text(&cached, value),
    )
    .await?;
    let verified = follow_snapshot_rule_resource(
        &cached.loaded.profile,
        &local.view,
        local.reference,
        Some(&binding),
        |value| read_cached_rule_text(&cached, value),
    )
    .await?;
    ensure!(
        document.binding == verified.binding,
        "parent rule resource changed; reopen the editor"
    );
    let current = local_remote_reference_with_namespace(&request, bound.as_ref())?;
    ensure!(
        local.binding == current.binding,
        "parent rule resource changed; reopen the editor"
    );
    let current_inputs = input_fingerprints_with_resources(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
        BTreeSet::from([current.reference.1]),
    )?;
    ensure!(
        inputs == current_inputs,
        "Cached configuration sources changed; reload the sources"
    );
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(crate::LocalRuleResourceSnapshotDocument {
        document,
        binding,
        local_selections: local.local_selections,
    })
}
