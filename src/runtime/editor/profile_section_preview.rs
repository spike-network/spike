//! Private, cache-only editor projections. No data plane is constructed.

use crate::profile::{ParseOptions, Profile};
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache, remote_include};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Classify the editor namespace without fetching or resolving module bodies.
/// This is a routing hint; a save must still validate its actual namespace.
pub fn file_editor_namespace_info(path: &Path, installed_dir: Option<&Path>) -> Result<Value> {
    let inspect = || -> Result<bool> {
        let profile = crate::profile::parse_file(path, &ParseOptions::default())?;
        if profile.sections.iter().any(|section| {
            (section.name == "Module" && !section.entries.is_empty())
                || section.entries.iter().any(|entry| match entry {
                    crate::profile::Entry::Include { paths, .. } => {
                        paths.iter().any(|path| remote_cache::looks_like_url(path))
                    }
                    _ => false,
                })
        }) {
            return Ok(true);
        }
        if let Some(dir) = installed_dir {
            let catalog = crate::runtime::modules::ModuleCatalog::at(dir);
            if catalog.list()?.iter().any(|module| module.enabled) {
                return Ok(true);
            }
            let root = path
                .canonicalize()?
                .parent()
                .context("Configuration has no folder")?
                .to_path_buf();
            return Ok(catalog
                .local_instances()?
                .iter()
                .any(|(path, instance)| instance.enabled && path.starts_with(&root)));
        }
        Ok(false)
    };
    let requires_cached_validation = inspect().map_err(|_| {
        anyhow::anyhow!("Configuration namespace is unavailable; reload the sources")
    })?;
    Ok(serde_json::json!({"requires_cached_validation": requires_cached_validation}))
}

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
    let prepare = || -> Result<Value> {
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
            let catalog =
                crate::profile::profile_section_source_catalog(&cached.root, section, None)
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
    };
    // Parser/planner failures may contain private declaration names or URLs.
    let result = prepare().map_err(|_| anyhow::anyhow!(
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

/// Validate a complete editor namespace without constructing a data plane.
pub fn document_errors(profile: &Profile) -> Vec<String> {
    let report = crate::profile::validate(
        profile,
        &crate::profile::ValidateOptions {
            check_rulesets: false,
            ..Default::default()
        },
    );
    let mut errors: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == crate::profile::Severity::Error)
        .map(|diagnostic| diagnostic.message.clone())
        .collect();
    errors.extend(crate::profile::keystore_reference_errors(profile));
    let scripts = crate::runtime::dns_script_names(profile);
    let mut script_kinds = BTreeMap::new();
    let mut unconditional_names = BTreeSet::new();
    for section in profile
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Script" | "Scripting"))
    {
        for entry in &section.entries {
            let crate::profile::Entry::Named {
                name,
                body,
                requirement,
                ..
            } = entry
            else {
                continue;
            };
            let key = name.to_ascii_lowercase();
            if requirement.is_none() && !unconditional_names.insert(key.clone()) {
                errors.push(format!("duplicate Script declaration `{name}`"));
            }
            match crate::runtime::inspect_script_declaration(body) {
                Ok(info) => {
                    script_kinds.entry(key).or_insert(info.kind);
                }
                Err(_) => errors.push(format!("invalid Script declaration `{name}`")),
            }
        }
    }
    for (rule, _, _) in crate::profile::collect_rules(profile) {
        match crate::profile::referenced_rule_scripts(&rule) {
            Ok(names) => {
                for name in names {
                    if script_kinds.get(&name.to_ascii_lowercase()) != Some(&"rule") {
                        errors.push(format!("rule references undefined rule script `{name}`"));
                    }
                }
            }
            Err(error) => errors.push(error),
        }
    }
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let (name, value) = match entry {
                crate::profile::Entry::Named { name, body, .. } => (name, body),
                crate::profile::Entry::KeyValue { key, value, .. } => (key, value),
                _ => continue,
            };
            let label =
                crate::profile::host_set_reference(name).map_or(name.as_str(), |(kind, _)| kind);
            match crate::runtime::inspect_host_mapping(name, value) {
                Err(error) => errors.push(format!("invalid Host mapping `{label}`: {error}")),
                Ok("script") => {
                    let script = value.split_once(':').map_or("", |(_, name)| name.trim());
                    if !scripts.iter().any(|name| name.eq_ignore_ascii_case(script)) {
                        errors.push(format!(
                            "Host mapping `{label}` references undefined DNS script `{script}`"
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    errors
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
    let cached = load_cached_sources(path, cache_root, installed_dir, expected_binding).await?;
    ensure!(
        document_errors(&cached.loaded.profile).is_empty(),
        "Cached configuration contains invalid declarations or references"
    );
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    let rule_count = cached
        .loaded
        .profile
        .sections_named("Rule")
        .flat_map(|section| &section.entries)
        .filter(|entry| matches!(entry, crate::profile::Entry::List { .. }))
        .count();
    let proxy_count = cached.loaded.profile.proxy_names().len();
    Ok(serde_json::json!({"valid": true, "binding": cached.binding,
        "environment_binding": cached.environment_binding,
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

#[derive(Clone, Copy)]
enum CachedEditGuardKind {
    Generation,
    Publication,
}

async fn validate_cached_document_edit_with_guard(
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
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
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
    digest.update(cached.environment_binding.as_bytes());
    digest.update(serde_json::to_vec(&edited)?);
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
    publication.update(serde_json::to_vec(&edited)?);
    publication.update(serde_json::to_vec(&publication_inputs)?);
    let publication_guard_binding = hex::encode(publication.finalize());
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
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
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
    let checked = async {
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
            "Tailscale" => super::tailscale_editor::validate_tailscale_editor_profile(
                profile,
                arg.context("Tailscale section name is required")?,
            )?,
            "MTProto" => super::mtproto_editor::validate_mtproto_editor_profile(profile)?,
            "Testing" => crate::profile::validate_testing_editor_profile(profile)
                .map_err(anyhow::Error::msg)?,
            "DHCP" => {
                crate::profile::validate_dhcp_editor_profile(profile).map_err(anyhow::Error::msg)?
            }
            "Snell Server" => crate::profile::validate_snell_server_editor_profile(profile)
                .map_err(anyhow::Error::msg)?,
            "Ponte" => crate::profile::validate_ponte_editor_profile(profile)
                .map_err(anyhow::Error::msg)?,
            "Ruleset" => {
                let options = resource_expand_options(&cached, installed_dir, &[]).await?;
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
        Ok::<(), anyhow::Error>(())
    }
    .await;
    checked.map_err(|_| anyhow::anyhow!("Cached section configuration is invalid"))?;
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(serde_json::json!({"valid": true, "binding": cached.binding}))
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
    let verify = || -> Result<()> {
        for (path, expected) in [
            (original_path, original_source),
            (candidate_path, source.as_str()),
        ] {
            ensure!(
                std::fs::symlink_metadata(path)?.is_file()
                    && super::profile_import::read_file(path)? == expected.as_bytes(),
                "Linked configuration sources changed; reopen the conversion"
            );
        }
        ensure!(
            original_path.canonicalize()? == original
                && candidate_path.canonicalize()? == candidate,
            "Linked configuration sources changed; reopen the conversion"
        );
        Ok(())
    };
    verify()?;
    if selected.is_empty() {
        let checked = validate_cached_document(&candidate, cache_root, installed_dir, None).await?;
        verify()?;
        return Ok(checked);
    }
    let profile = crate::profile::parse_str(
        original_source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow::anyhow!("Original configuration is invalid"))?;
    let managed = crate::profile::ManagedConfig::from_profile(&profile)
        .ok()
        .flatten()
        .context("Original configuration is not managed")?;
    let upstream_url = crate::profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| anyhow::anyhow!("Original managed upstream is invalid"))?;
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
    let mut view = super::profile_section_view::loaded_section_view(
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
    let mut view = super::profile_section_view::source_document_view(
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
    let inventory = super::profile_section_view::named_section_inventory(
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

#[derive(serde::Serialize)]
pub struct CachedNamedTunnelProxySources {
    pub sources: super::named_tunnel_proxy_sources::NamedTunnelProxySources,
    pub namespace_binding: String,
    pub tunnel_view: Value,
    pub read_only_tunnel_sources: Vec<ReadOnlyNamedTunnelProjection>,
}

#[derive(serde::Serialize)]
pub struct NewNamedTunnelProxyDraft {
    pub definition: crate::profile::ProxyDefinition,
    pub sources: Option<super::named_tunnel_proxy_sources::NamedTunnelProxySources>,
    pub cached_sources: Option<CachedNamedTunnelProxySources>,
}

/// Allocate only in a draft; publication remains guarded by the full namespace.
pub async fn prepare_new_named_tunnel_proxy(
    path: &Path,
    proxy_path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    mut definition: crate::profile::ProxyDefinition,
) -> Result<NewNamedTunnelProxyDraft> {
    let section = match definition.protocol.to_ascii_lowercase().as_str() {
        "wireguard" => "WireGuard",
        "tailscale" => "Tailscale",
        _ => return Err(anyhow!("Node does not reference a named tunnel")),
    };
    ensure!(
        !definition
            .parameters
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("section-name")),
        "New tunnel draft already has a section reference"
    );
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
    let mut names = crate::profile::profile_named_section_names(&cached.loaded.profile, section)
        .map_err(anyhow::Error::msg)?;
    for block in cached.loaded.profile.sections_named("Proxy") {
        for entry in &block.entries {
            let crate::profile::Entry::Named { body, .. } = entry else {
                continue;
            };
            let node = crate::profile::parse_proxy_definition(body).map_err(|_| {
                anyhow!("Node reference inventory is incomplete; repair the configuration first")
            })?;
            if node.protocol.eq_ignore_ascii_case(section)
                && let Some(reference) = crate::profile::proxy_editor_presentation(&node)
                    .and_then(|presentation| presentation.effective_section_name)
            {
                names.push(reference);
            }
        }
    }
    let reserved: BTreeSet<_> = names
        .into_iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let name = (1..=reserved.len() + 1)
        .map(|index| {
            if index == 1 {
                section.to_owned()
            } else {
                format!("{section} {index}")
            }
        })
        .find(|candidate| !reserved.contains(&candidate.to_ascii_lowercase()))
        .ok_or_else(|| anyhow!("Named tunnel namespace is exhausted"))?;
    definition
        .parameters
        .push(("section-name".to_owned(), name));
    let sources = read_cached_named_tunnel_proxy_sources(
        path,
        proxy_path,
        cache_root,
        installed_dir,
        &definition,
        Some(&cached.binding),
    )
    .await?;
    ensure!(!sources.sources.proxy_read_only, "Node source is read-only");
    if file_editor_namespace_info(path, installed_dir)?["requires_cached_validation"] == true {
        return Ok(NewNamedTunnelProxyDraft {
            definition,
            sources: None,
            cached_sources: Some(sources),
        });
    }
    let local = super::named_tunnel_proxy_sources::read_named_tunnel_proxy_sources(
        path,
        proxy_path,
        &definition,
        installed_dir,
    )?;
    ensure!(
        local.references_complete && !local.proxy_read_only,
        "Node sources changed; reopen the editor"
    );
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(NewNamedTunnelProxyDraft {
        definition,
        sources: Some(local),
        cached_sources: None,
    })
}

#[derive(serde::Serialize)]
pub struct ReadOnlyNamedTunnelProjection {
    pub id: String,
    pub kind: &'static str,
    pub display_path: String,
    pub source: String,
    pub read_only: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedNamedTunnelProxyEditPlan {
    pub profile_path: PathBuf,
    pub cache_dir: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub namespace_binding: String,
    pub plan: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyEditPlan,
    pub validation: CachedNamedTunnelEditValidation,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedNamedTunnelEditValidation {
    pub binding: String,
    pub guard_binding: String,
    pub publication_guard_binding: String,
    pub error_ids: Vec<String>,
}

/// Bind locally editable documents to references in the complete cached profile.
/// Remote and installed module declarations remain outside the writable catalog.
pub async fn read_cached_named_tunnel_proxy_sources(
    path: &Path,
    proxy_path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: Option<&str>,
) -> Result<CachedNamedTunnelProxySources> {
    let context = read_cached_named_tunnel_proxy_context(
        path,
        cache_root,
        installed_dir,
        definition,
        expected_binding,
    )
    .await?;
    let namespace_binding = context["namespace_binding"]
        .as_str()
        .context("Cached tunnel namespace binding is missing")?
        .to_owned();
    let mut sources = super::named_tunnel_proxy_sources::read_named_tunnel_proxy_sources(
        path,
        proxy_path,
        definition,
        installed_dir,
    )?;
    sources.references_complete = context["references_complete"] == true;
    sources.shared_nodes = serde_json::from_value(context["shared_nodes"].clone())?;
    for node in &mut sources.shared_nodes {
        if !remote_cache::looks_like_url(&node.path.to_string_lossy()) {
            node.path = node
                .path
                .canonicalize()
                .context("Shared node source is unavailable")?;
        }
    }
    bind_cached_named_tunnel_sources(&mut sources, &namespace_binding)?;
    let cached =
        load_cached_sources(path, cache_root, installed_dir, Some(&namespace_binding)).await?;
    let read_only_tunnel_sources =
        read_only_named_tunnel_projections(&cached, &sources, installed_dir).map_err(|_| {
            anyhow::anyhow!("Named tunnel source views are unavailable; reload the sources")
        })?;
    let result = CachedNamedTunnelProxySources {
        sources,
        namespace_binding,
        tunnel_view: context["tunnel_view"].clone(),
        read_only_tunnel_sources,
    };
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Cached named tunnel sources exceed the size limit"
    );
    load_cached_sources(
        path,
        cache_root,
        installed_dir,
        Some(&result.namespace_binding),
    )
    .await?;
    Ok(result)
}

fn read_only_named_tunnel_projections(
    cached: &CachedSources,
    sources: &super::named_tunnel_proxy_sources::NamedTunnelProxySources,
    installed_dir: Option<&Path>,
) -> Result<Vec<ReadOnlyNamedTunnelProjection>> {
    let local: BTreeSet<_> = sources
        .tunnel_sources
        .iter()
        .map(|source| source.path.clone())
        .collect();
    let modules = prepare_cached_editor_modules(&cached.root, installed_dir)?;
    let mut origins = Vec::new();
    let mut seen = BTreeSet::new();
    for block in cached
        .loaded
        .profile
        .sections_named(&sources.section)
        .filter(|block| block.arg.as_deref() == Some(&sources.name))
    {
        for origin in block
            .file
            .iter()
            .chain(block.entries.iter().filter_map(|entry| entry.file()))
        {
            if origin == Path::new("<string>") {
                continue;
            }
            let remote = remote_cache::looks_like_url(&origin.to_string_lossy());
            let canonical = if remote {
                origin.clone()
            } else {
                origin.canonicalize()?
            };
            if !local.contains(&canonical) && seen.insert(origin.clone()) {
                origins.push((origin.clone(), canonical, remote));
            }
        }
    }
    for (url, document) in &cached.loaded.remote_documents {
        let origin = PathBuf::from(url);
        if document.contains_section(&sources.section, Some(&sources.name))
            && seen.insert(origin.clone())
        {
            origins.push((origin.clone(), origin, true));
        }
    }
    ensure!(
        origins.len() <= 128,
        "Named tunnel projections exceed the source limit"
    );
    let mut projections = Vec::new();
    for (origin, canonical, remote) in origins {
        let (kind, display_path) = if remote {
            let host = reqwest::Url::parse(&origin.to_string_lossy())?
                .host_str()
                .unwrap_or_default()
                .to_owned();
            ("remote", host)
        } else {
            (
                "external",
                canonical
                    .file_name()
                    .context("Named tunnel source has no filename")?
                    .to_string_lossy()
                    .into_owned(),
            )
        };
        let text = if remote {
            cached
                .loaded
                .remote_documents
                .get(&origin.to_string_lossy().into_owned())
                .context("Named tunnel source is unavailable")?
                .text
                .to_string()
        } else {
            String::from_utf8(super::profile_import::read_file(&canonical)?)?
        };
        let parsed = crate::profile::parse_str(
            &text,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )?;
        let source = crate::profile::profile_section_view_source(
            &parsed,
            &sources.section,
            Some(&sources.name),
            None,
        )
        .map_err(anyhow::Error::msg)?;
        projections.push(ReadOnlyNamedTunnelProjection {
            id: hex::encode(Sha256::digest(origin.as_os_str().as_encoded_bytes())),
            kind,
            display_path,
            source,
            read_only: true,
        });
    }
    for declaration in modules.sources {
        let path = &declaration.source.path;
        let text = String::from_utf8(super::profile_import::read_file(path)?)?;
        let parsed = crate::profile::parse_module_source_with_arguments(
            &text,
            path,
            &ParseOptions::default(),
            &declaration.arguments,
        )?;
        if !parsed
            .sections_named(&sources.section)
            .any(|block| block.arg.as_deref() == Some(&sources.name))
        {
            continue;
        }
        let source = crate::profile::profile_section_view_source(
            &parsed,
            &sources.section,
            Some(&sources.name),
            None,
        )
        .map_err(anyhow::Error::msg)?;
        projections.push(ReadOnlyNamedTunnelProjection {
            id: hex::encode(Sha256::digest(serde_json::to_vec(&(
                &declaration.source.name,
                path.canonicalize()?,
                &declaration.arguments,
            ))?)),
            kind: "module",
            display_path: declaration.source.name,
            source,
            read_only: true,
        });
    }
    ensure!(
        projections.len() <= 128,
        "Named tunnel projections exceed the source limit"
    );
    Ok(projections)
}

pub(in crate::runtime) struct CachedEditorModules {
    parsed: Profile,
    instance_arguments: crate::profile::ModuleInstanceArguments,
    source_arguments: crate::profile::ModuleSourceArguments,
    pub(super) sources: Vec<crate::profile::ModuleResolvedDeclaration>,
}

fn prepare_cached_editor_modules(
    root: &Path,
    installed_dir: Option<&Path>,
) -> Result<CachedEditorModules> {
    let options = ParseOptions::default();
    let parsed = crate::profile::parse_file(root, &options)?;
    prepare_bound_editor_modules(parsed, root, installed_dir)
}

pub(in crate::runtime) fn prepare_bound_editor_modules(
    mut parsed: Profile,
    root: &Path,
    installed_dir: Option<&Path>,
) -> Result<CachedEditorModules> {
    let options = ParseOptions::default();
    let mut instance_arguments = Default::default();
    let mut source_arguments = Default::default();
    if let Some(dir) = installed_dir {
        let catalog = crate::runtime::modules::ModuleCatalog::at(dir);
        instance_arguments = catalog.instance_arguments()?;
        source_arguments = catalog.local_arguments()?;
        catalog.merge_enabled_into_profile(&mut parsed)?;
        catalog.merge_enabled_local_into_profile(&mut parsed, root)?;
    }
    let mut sources = crate::profile::resolve_profile_module_sources_with_arguments(
        &parsed,
        root,
        &options,
        installed_dir,
    )?;
    for declaration in &mut sources {
        let mut arguments = BTreeMap::new();
        if installed_dir.is_some_and(|dir| {
            dir.join(format!("{}.sgmodule", declaration.source.name)) == declaration.source.path
        }) && let Some(values) = instance_arguments.get(&declaration.source.name)
        {
            arguments.extend(values.clone());
        }
        if let Some(values) = source_arguments.get(&declaration.source.path.canonicalize()?) {
            arguments.extend(values.clone());
        }
        arguments.extend(std::mem::take(&mut declaration.arguments));
        declaration.arguments = arguments;
    }
    Ok(CachedEditorModules {
        parsed,
        instance_arguments,
        source_arguments,
        sources,
    })
}

fn named_tunnel_effective_source(profile: &Profile, section: &str, name: &str) -> Result<String> {
    let mut projection = empty_profile();
    projection.sections.extend(
        profile
            .sections_named(section)
            .filter(|block| block.arg.as_deref() == Some(name))
            .cloned(),
    );
    for block in &mut projection.sections {
        if block.name != section || block.arg.as_deref() != Some(name) {
            continue;
        }
        for entry in &mut block.entries {
            if let crate::profile::Entry::KeyValue {
                key,
                value,
                requirement,
                raw,
                ..
            } = entry
            {
                *raw = format!("{key} = {value}");
                if let Some(requirement) = requirement {
                    raw.push(' ');
                    raw.push_str(requirement);
                }
            }
        }
    }
    crate::profile::profile_section_view_source(&projection, section, Some(name), None)
        .map_err(anyhow::Error::msg)
}

fn bind_cached_named_tunnel_sources(
    sources: &mut super::named_tunnel_proxy_sources::NamedTunnelProxySources,
    namespace_binding: &str,
) -> Result<()> {
    sources.binding.clear();
    let mut digest = Sha256::new();
    digest.update(b"cached-named-tunnel-sources-v1");
    digest.update(namespace_binding.as_bytes());
    digest.update(serde_json::to_vec(&sources)?);
    sources.binding = hex::encode(digest.finalize());
    Ok(())
}

pub async fn plan_cached_named_tunnel_proxy_edit(
    cache_root: &Path,
    expected_namespace_binding: &str,
    draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
) -> Result<CachedNamedTunnelProxyEditPlan> {
    plan_cached_named_tunnel_proxy_edit_inner(cache_root, expected_namespace_binding, draft, None)
        .await
}

pub async fn plan_cached_copied_named_tunnel_proxy_edit(
    cache_root: &Path,
    expected_namespace_binding: &str,
    draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    original_name: &str,
) -> Result<CachedNamedTunnelProxyEditPlan> {
    plan_cached_named_tunnel_proxy_edit_inner(
        cache_root,
        expected_namespace_binding,
        draft,
        Some(original_name),
    )
    .await
}

async fn plan_cached_named_tunnel_proxy_edit_inner(
    cache_root: &Path,
    expected_namespace_binding: &str,
    draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    original_name: Option<&str>,
) -> Result<CachedNamedTunnelProxyEditPlan> {
    let snapshot = read_cached_named_tunnel_proxy_sources(
        &draft.profile_path,
        &draft.proxy_path,
        cache_root,
        draft.installed_dir.as_deref(),
        draft.mutation.definition(),
        Some(expected_namespace_binding),
    )
    .await?;
    let profile_path = draft.profile_path.clone();
    let installed_dir = draft.installed_dir.clone();
    ensure!(
        snapshot.sources.binding == draft.expected_binding,
        "Configuration sources changed; reopen the editor"
    );
    let seed = if let Some(original_name) = original_name {
        super::named_tunnel_proxy_sources::validate_copy_origin(
            &draft,
            &snapshot.sources,
            original_name,
        )?;
        Some(
            cached_named_tunnel_copy_seed(
                &snapshot.sources,
                cache_root,
                installed_dir.as_deref(),
                &snapshot.namespace_binding,
                original_name,
            )
            .await?,
        )
    } else {
        None
    };
    let plan =
        super::named_tunnel_proxy_sources::plan_named_tunnel_proxy_edit_from_sources_with_seed(
            draft,
            snapshot.sources,
            seed,
        )?;
    let edited: Vec<_> = plan
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| doc.path.clone())
        .collect();
    let validation = serde_json::from_value(
        validate_cached_document_edit(
            &profile_path,
            cache_root,
            installed_dir.as_deref(),
            &edited,
            None,
            None,
        )
        .await?,
    )?;
    load_cached_sources(
        &profile_path,
        cache_root,
        installed_dir.as_deref(),
        Some(&snapshot.namespace_binding),
    )
    .await?;
    Ok(CachedNamedTunnelProxyEditPlan {
        profile_path,
        cache_dir: cache_root.into(),
        installed_dir,
        namespace_binding: snapshot.namespace_binding,
        plan,
        validation,
    })
}

pub(in crate::runtime) async fn cached_named_tunnel_copy_seed(
    sources: &super::named_tunnel_proxy_sources::NamedTunnelProxySources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: &str,
    original_name: &str,
) -> Result<crate::profile::PolicyFileEdit> {
    let cached = load_cached_sources(
        &sources.profile_path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    let mut policy = remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let annotated = load(
        &cached.root,
        &options,
        &cached.lease.root,
        installed_dir,
        &policy,
    )
    .await?;
    fn semantics(profile: &Profile) -> Result<Value> {
        let mut profile = profile.clone();
        for section in &mut profile.sections {
            section
                .entries
                .retain(|entry| !matches!(entry, crate::profile::Entry::Comment { .. }));
        }
        fn strip_origins(value: &mut Value) {
            match value {
                Value::Object(fields) => {
                    fields.remove("file");
                    for value in fields.values_mut() {
                        strip_origins(value);
                    }
                }
                Value::Array(values) => {
                    for value in values {
                        strip_origins(value);
                    }
                }
                _ => {}
            }
        }
        let mut value = serde_json::to_value(profile)?;
        strip_origins(&mut value);
        Ok(value)
    }
    ensure!(
        semantics(&annotated.profile)? == semantics(&cached.loaded.profile)?
            && annotated.remote_documents == cached.loaded.remote_documents,
        "Copy namespace changed during materialization"
    );
    super::named_tunnel_proxy_sources::validate_copy_namespace(
        sources,
        &annotated.profile,
        original_name,
    )?;
    let mut origins = BTreeSet::new();
    for block in annotated
        .profile
        .sections_named(&sources.section)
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
    let modules = prepare_cached_editor_modules(&cached.root, installed_dir)?;
    let mut module_texts = BTreeMap::new();
    let mut module_bytes = 0usize;
    for declaration in modules.sources {
        let path = declaration.source.path;
        let canonical = path.canonicalize()?;
        let text = String::from_utf8(super::profile_import::read_file(&path)?)?;
        let expanded = crate::profile::expand_module_source_arguments(
            &text,
            &path,
            &options,
            &declaration.arguments,
        )?;
        let instance_origins = [
            crate::profile::module_editor_source_origin(&path, &expanded),
            crate::profile::module_editor_source_origin(&canonical, &expanded),
        ];
        let matching: Vec<_> = origins
            .iter()
            .filter(|origin| instance_origins.contains(origin))
            .collect();
        for origin in matching {
            module_bytes = module_bytes.saturating_add(expanded.len());
            ensure!(
                module_bytes <= 32 * 1024 * 1024,
                "Copy module sources exceed the size limit"
            );
            if let Some(previous) = module_texts.insert(origin.clone(), expanded.clone()) {
                ensure!(
                    previous == expanded,
                    "Copy module source identity changed during materialization"
                );
            }
        }
    }
    let mut documents = Vec::new();
    let mut bytes = 0usize;
    for path in origins {
        let text = if let Some(text) = module_texts.get(&path) {
            text.clone()
        } else if let Some(document) = annotated
            .remote_documents
            .get(&path.to_string_lossy().to_string())
        {
            document.text.to_string()
        } else {
            ensure!(
                !path.to_string_lossy().starts_with("<module-editor:"),
                "Copy module instance is no longer bound to its source"
            );
            String::from_utf8(
                super::profile_import::read_file(&path)
                    .map_err(|_| anyhow!("Copy source is unavailable"))?,
            )?
        };
        bytes = bytes.saturating_add(text.len());
        ensure!(
            bytes <= 32 * 1024 * 1024,
            "Copy sources exceed the size limit"
        );
        documents.push(crate::profile::PolicyFileEdit {
            path,
            original: text.clone(),
            source: text,
        });
    }
    let fragment = super::named_tunnel_proxy_sources::materialize_copy_fragment(
        &annotated.profile,
        &documents,
        &sources.section,
        original_name,
        &sources.name,
    )
    .map_err(|_| anyhow!("Copy origin requires fully materialized tunnel declarations"))?;
    load_cached_sources(
        &sources.profile_path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    super::named_tunnel_proxy_sources::append_copy_fragment(sources, &fragment)
}

/// Check file identities and full cached dependencies around a native transaction.
/// Published text also passes section-specific validation against the same binding.
pub async fn verify_cached_named_tunnel_proxy_edit(
    envelope: &CachedNamedTunnelProxyEditPlan,
    published: Option<&[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource]>,
) -> Result<Value> {
    verify_cached_named_tunnel_proxy_edit_with_guard(
        envelope,
        published,
        CachedEditGuardKind::Generation,
    )
    .await
}

pub async fn verify_cached_named_tunnel_proxy_edit_publication(
    envelope: &CachedNamedTunnelProxyEditPlan,
    published: &[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource],
) -> Result<Value> {
    verify_cached_named_tunnel_proxy_edit_with_guard(
        envelope,
        Some(published),
        CachedEditGuardKind::Publication,
    )
    .await
}

async fn verify_cached_named_tunnel_proxy_edit_with_guard(
    envelope: &CachedNamedTunnelProxyEditPlan,
    published: Option<&[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource]>,
    kind: CachedEditGuardKind,
) -> Result<Value> {
    super::named_tunnel_proxy_sources::verify_named_tunnel_proxy_edit_sources(
        &envelope.plan,
        published,
    )?;
    if published.is_none() {
        load_cached_sources(
            &envelope.profile_path,
            &envelope.cache_dir,
            envelope.installed_dir.as_deref(),
            Some(&envelope.namespace_binding),
        )
        .await?;
    }
    let edited: Vec<_> = envelope
        .plan
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| doc.path.clone())
        .collect();
    let expected_guard = match kind {
        CachedEditGuardKind::Generation => &envelope.validation.guard_binding,
        CachedEditGuardKind::Publication => &envelope.validation.publication_guard_binding,
    };
    let validation = validate_cached_document_edit_with_guard(
        &envelope.profile_path,
        &envelope.cache_dir,
        envelope.installed_dir.as_deref(),
        &edited,
        Some(expected_guard),
        Some(&envelope.validation.error_ids),
        kind,
    )
    .await?;
    if published.is_some() {
        validate_cached_section(
            &envelope.profile_path,
            &envelope.cache_dir,
            envelope.installed_dir.as_deref(),
            &envelope.plan.section,
            Some(&envelope.plan.name),
            validation["binding"].as_str(),
        )
        .await?;
    }
    super::named_tunnel_proxy_sources::verify_named_tunnel_proxy_edit_sources(
        &envelope.plan,
        published,
    )?;
    Ok(validation)
}

/// Recover only a publisher's guarded rollback. Restored bytes and identities,
/// unchanged cached dependencies, and the original window scope must all match.
pub async fn rebind_cached_named_tunnel_proxy_sources_after_rollback(
    envelope: &CachedNamedTunnelProxyEditPlan,
    restored: &[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource],
    proxy_path: &Path,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: &str,
) -> Result<CachedNamedTunnelProxySources> {
    rebind_cached_named_tunnel_proxy_sources_with_guard(
        envelope,
        restored,
        proxy_path,
        definition,
        expected_binding,
        CachedEditGuardKind::Generation,
    )
    .await
}

pub async fn rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
    envelope: &CachedNamedTunnelProxyEditPlan,
    restored: &[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource],
    proxy_path: &Path,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: &str,
) -> Result<CachedNamedTunnelProxySources> {
    rebind_cached_named_tunnel_proxy_sources_with_guard(
        envelope,
        restored,
        proxy_path,
        definition,
        expected_binding,
        CachedEditGuardKind::Publication,
    )
    .await
}

async fn rebind_cached_named_tunnel_proxy_sources_with_guard(
    envelope: &CachedNamedTunnelProxyEditPlan,
    restored: &[super::named_tunnel_proxy_sources::PublishedNamedTunnelSource],
    proxy_path: &Path,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: &str,
    kind: CachedEditGuardKind,
) -> Result<CachedNamedTunnelProxySources> {
    super::named_tunnel_proxy_sources::verify_named_tunnel_proxy_restored_sources(
        &envelope.plan,
        restored,
    )?;
    let changed: BTreeSet<_> = envelope
        .plan
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| doc.path.clone())
        .collect();
    let edited: Vec<_> = changed.iter().cloned().collect();
    let expected_guard = match kind {
        CachedEditGuardKind::Generation => &envelope.validation.guard_binding,
        CachedEditGuardKind::Publication => &envelope.validation.publication_guard_binding,
    };
    let validation = validate_cached_document_edit_with_guard(
        &envelope.profile_path,
        &envelope.cache_dir,
        envelope.installed_dir.as_deref(),
        &edited,
        Some(expected_guard),
        Some(&envelope.validation.error_ids),
        kind,
    )
    .await?;
    let mut snapshot = read_cached_named_tunnel_proxy_sources(
        &envelope.profile_path,
        proxy_path,
        &envelope.cache_dir,
        envelope.installed_dir.as_deref(),
        definition,
        validation["binding"].as_str(),
    )
    .await?;
    let fresh_binding = snapshot.sources.binding.clone();
    let fresh_fingerprints = snapshot.sources.fingerprints.clone();
    // Other cached forms may own different documents. Normalize only identities
    // for this transaction's changed files, preserving each form's own scope.
    for current in &mut snapshot.sources.fingerprints {
        if changed.contains(&current.path) {
            let original = envelope
                .plan
                .fingerprints
                .iter()
                .find(|file| file.path == current.path)
                .context("Restored source fingerprint is missing")?;
            ensure!(
                current.sha256 == original.sha256,
                "Restored configuration text changed"
            );
            current.identity = original.identity;
        }
    }
    bind_cached_named_tunnel_sources(&mut snapshot.sources, &envelope.namespace_binding)?;
    ensure!(
        snapshot.sources.binding == expected_binding,
        "Cached configuration namespace changed after rollback; reopen the editor"
    );
    snapshot.sources.fingerprints = fresh_fingerprints;
    snapshot.sources.binding = fresh_binding;
    super::named_tunnel_proxy_sources::verify_named_tunnel_proxy_restored_sources(
        &envelope.plan,
        restored,
    )?;
    let checked = validate_cached_document_edit_with_guard(
        &envelope.profile_path,
        &envelope.cache_dir,
        envelope.installed_dir.as_deref(),
        &edited,
        Some(expected_guard),
        Some(&envelope.validation.error_ids),
        kind,
    )
    .await?;
    ensure!(
        checked["binding"] == snapshot.namespace_binding,
        "Cached configuration sources changed during rollback recovery"
    );
    Ok(snapshot)
}

/// Complete named-tunnel context from one bound cache namespace. This is a
/// read projection; it does not authorize physical writes or publish a draft.
pub async fn read_cached_named_tunnel_proxy_context(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: Option<&str>,
) -> Result<Value> {
    let section = match definition.protocol.to_ascii_lowercase().as_str() {
        "wireguard" => "WireGuard",
        "tailscale" => "Tailscale",
        _ => anyhow::bail!("Node does not reference a named tunnel"),
    };
    let name = crate::profile::proxy_editor_presentation(definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow::anyhow!("Node has no effective named tunnel reference"))?;
    validate_editor_section(section, Some(&name))?;
    let cached = load_cached_sources(path, cache_root, installed_dir, expected_binding).await?;
    let mut shared_nodes = Vec::new();
    let mut references_complete = true;
    for block in cached.loaded.profile.sections_named("Proxy") {
        for entry in &block.entries {
            let crate::profile::Entry::Named {
                name: node_name,
                body,
                requirement,
                line,
                file,
                ..
            } = entry
            else {
                continue;
            };
            let Ok(node) = crate::profile::parse_proxy_definition(body) else {
                references_complete = false;
                continue;
            };
            if node.protocol.eq_ignore_ascii_case(section)
                && crate::profile::proxy_editor_presentation(&node)
                    .and_then(|presentation| presentation.effective_section_name)
                    .as_deref()
                    == Some(&name)
            {
                let origin = file
                    .as_deref()
                    .or(block.file.as_deref())
                    .unwrap_or(&cached.root);
                let path = if remote_cache::looks_like_url(&origin.to_string_lossy()) {
                    PathBuf::from(remote_cache::redact_remote_url(&origin.to_string_lossy()))
                } else {
                    origin.to_path_buf()
                };
                shared_nodes.push(serde_json::json!({"path": path, "line": line,
                    "name": node_name, "requirement": requirement,
                    "source_id": hex::encode(Sha256::digest(origin.as_os_str().as_encoded_bytes()))}));
            }
        }
    }
    let mut tunnel_view = super::profile_section_view::loaded_section_view(
        &cached.loaded.profile,
        &cached.root,
        0,
        section,
        Some(&name),
        &cached.loaded.remote_documents,
    )?;
    tunnel_view["kind"] = "cached".into();
    tunnel_view["revision"] = Value::Null;
    tunnel_view["binding"] = cached.binding.clone().into();
    tunnel_view["source"] =
        named_tunnel_effective_source(&cached.loaded.profile, section, &name)?.into();
    let result = serde_json::json!({"kind": "cached", "profile_path": cached.root,
        "namespace_binding": cached.binding, "section": section, "name": name,
        "references_complete": references_complete, "shared_nodes": shared_nodes, "tunnel_view": tunnel_view});
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Cached named tunnel context exceeds the size limit"
    );
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(result)
}

fn empty_profile() -> Profile {
    Profile {
        path: None,
        meta: Vec::new(),
        sections: Vec::new(),
        expanded_includes: Vec::new(),
        include_requirements: Vec::new(),
    }
}

pub(in crate::runtime) fn validate_editor_section(section: &str, arg: Option<&str>) -> Result<()> {
    crate::profile::profile_section_view_source(&empty_profile(), section, arg, None)
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

pub(in crate::runtime) struct CachedSources {
    pub(super) root: PathBuf,
    pub(super) loaded: remote_include::ProfileWithDocuments,
    pub(super) binding: String,
    environment_binding: String,
    pub(super) lease: CacheRead,
}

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
        mutation: super::named_tunnel_proxy_editor::ProxyDraftMutation,
    },
    NamedTunnel {
        draft: super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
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
    pub fingerprints: Vec<super::profile_file_management::ProfileFileFingerprint>,
    pub source_targets: Vec<super::profile_source_edit::ProfileSourceTarget>,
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
    phase: super::profile_source_edit::ProfileSourceEditPhase<'_>,
    after_runtime_reload: bool,
) -> Result<Value> {
    use super::profile_source_edit::{ProfileSourceEditPhase, verify_profile_source_edit};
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
            super::profile_source_edit::ProfileSourceEditPhase::Original,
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
        }))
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
        use super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::profile_source_edit::ProfileSourceTarget;
        ensure!(
            serde_json::to_vec(&node)?
                .len()
                .saturating_add(serde_json::to_vec(keystore)?.len())
                <= 4 * 1024 * 1024,
            "Editor save draft exceeds the input limit"
        );
        self.verify().await?;
        let (proxy_path, mutation, dependencies, sections, extra_fingerprints, extra_targets) =
            match node {
                EditorProxySaveDraft::Proxy {
                    proxy_path,
                    mutation,
                } => {
                    ensure!(
                        proxy_path.is_absolute()
                            && std::fs::symlink_metadata(&proxy_path)?.is_file(),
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
                    (
                        path.clone(),
                        mutation,
                        vec![crate::profile::PolicyFileEdit {
                            path,
                            original: document.original,
                            source,
                        }],
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    )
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
                    (
                        path,
                        mutation,
                        plan.documents,
                        vec![crate::profile::LinkedProfileSection {
                            name: plan.section,
                            arg: Some(plan.name),
                        }],
                        plan.fingerprints,
                        plan.source_targets,
                    )
                }
            };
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
        let mut fingerprints = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for document in &candidate.documents {
            fingerprints.insert(
                document.path.clone(),
                super::profile_file_management::fingerprint(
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
                    super::profile_file_management::fingerprint(path, None)?,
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
            fingerprints: fingerprints.into_values().collect(),
            source_targets: targets.into_values().collect(),
            validation,
            sections,
            shared_references,
            acknowledge_shared_references,
        };
        super::profile_source_edit::verify_profile_source_edit(
            &plan.documents,
            &plan.fingerprints,
            &plan.source_targets,
            super::profile_source_edit::ProfileSourceEditPhase::Original,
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
        let prepare = || -> Result<EditorKeystoreCandidate> {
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
                let bytes = super::profile_import::read_file(&path)?;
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
            let mut rename_writable = BTreeSet::new();
            if draft
                .steps
                .iter()
                .any(|step| matches!(step, EditorKeystoreDraftStep::Rename { .. }))
            {
                let mut readonly = modules.clone();
                for section in ["Keystore", "Proxy", "MITM"] {
                    let catalog =
                        crate::profile::profile_section_source_catalog(&cached.root, section, None)
                            .map_err(|_| anyhow!("Keystore rename sources unavailable"))?;
                    readonly.extend(
                        catalog
                            .sources
                            .into_iter()
                            .filter(|source| source.read_only)
                            .map(|source| source.path),
                    );
                    rename_writable
                        .extend(catalog.documents.into_iter().map(|document| document.path));
                }
                rename_writable.retain(|path| {
                    !readonly.contains(path) && !protected.iter().any(|root| path.starts_with(root))
                });
            }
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
        };
        // Do not expose declaration names, key material, source paths or URLs.
        let candidate = prepare().map_err(|_| {
            anyhow!("Keystore draft is unavailable; check editable sources and reload")
        })?;
        self.verify().await?;
        Ok(candidate)
    }

    pub(crate) async fn named_tunnel_draft_namespace(
        &self,
        definition: &crate::profile::ProxyDefinition,
        dependency: super::named_tunnel_proxy_sources::EditorNamedTunnelDraft,
        keystore: Option<&EditorKeystoreDraft>,
    ) -> Result<remote_include::ProfileWithDocuments> {
        ensure!(
            serde_json::to_vec(&dependency)?.len() <= 4 * 1024 * 1024,
            "Editor dependency draft exceeds 4 MiB"
        );
        let mut draft = dependency.draft;
        ensure!(
            draft.profile_path.canonicalize()? == self.path.canonicalize()?
                && serde_json::to_value(draft.mutation.definition())?
                    == serde_json::to_value(definition)?,
            "Editor dependency draft does not match the test source"
        );
        draft.installed_dir = self.installed_dir.clone();
        // Shared-reference acknowledgement protects publication. A private
        // candidate cannot modify any of those sources or active decisions.
        draft.acknowledge_shared_references = true;
        self.verify().await?;
        if let Some(graph) = dependency.copy_graph {
            ensure!(
                dependency.original_name.is_none(),
                "Editor copy draft has ambiguous origins"
            );
            let namespace = graph
                .editor_draft_namespace(&self.path, &self.binding, draft, keystore)
                .await?;
            self.verify().await?;
            return Ok(namespace);
        }
        let plan = match dependency.original_name {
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

    pub(crate) fn namespace(&self) -> &remote_include::ProfileWithDocuments {
        &self.loaded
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

    pub(crate) async fn validate_tailscale_authorization_source(
        &self,
        selected: &Path,
        definition: &crate::profile::ProxyDefinition,
        candidate: &Profile,
        copy_graph: Option<&super::profile_unlink_transaction::CachedNamedTunnelCopyGraphSources>,
    ) -> Result<()> {
        self.verify().await?;
        ensure!(
            definition.protocol.eq_ignore_ascii_case("tailscale"),
            "Authorization requires a Tailscale draft"
        );
        let name = crate::profile::proxy_editor_presentation(definition)
            .and_then(|presentation| presentation.effective_section_name)
            .context("Authorization section is missing")?;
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
        let writable = |section, arg| -> Result<BTreeSet<PathBuf>> {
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
        };
        let selected = selected
            .canonicalize()
            .map_err(|_| anyhow!("Authorization source is unavailable"))?;
        ensure!(
            writable("Proxy", None)?.contains(&selected),
            "Authorization node source is read-only or unrelated"
        );
        if let Some(graph) = copy_graph {
            graph
                .verify_authorization_sources(&self.path, &self.binding, &name, candidate)
                .await?;
            return self.verify().await;
        }
        let tunnel_sources = writable("Tailscale", Some(&name))?;
        let mut found = false;
        for section in candidate
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name.as_str()))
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

#[derive(serde::Deserialize)]
pub struct CachedProfileRenameRequest {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub name: String,
    pub protected_paths: Vec<PathBuf>,
    pub expected_bindings: Option<BTreeMap<PathBuf, String>>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedProfileRenamePlan {
    pub plan: super::profile_rename::ProfileRenamePlan,
    pub namespace_bindings: BTreeMap<PathBuf, String>,
    pub directory_identity: Option<[u64; 2]>,
    pub namespace_guards: BTreeMap<PathBuf, CachedRenameNamespaceGuard>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedRenameNamespaceGuard {
    pub binding: String,
    pub error_ids: BTreeSet<String>,
}

/// Plan a file rename against every root's pinned namespace, without writes or fetches.
pub async fn plan_cached_profile_rename(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedProfileRenameRequest,
) -> Result<CachedProfileRenamePlan> {
    let directory = request.directory.canonicalize()?;
    let directory_identity = super::profile_file_management::path_identity(&directory)?;
    ensure!(
        request.protected_paths.len() <= 128,
        "Too many protected configuration paths"
    );
    let mut roots: BTreeSet<_> = super::profile_file_management::roots(&directory)?
        .into_iter()
        .collect();
    for path in &request.protected_paths {
        roots.insert(path.canonicalize()?);
    }
    if let Some(expected) = &request.expected_bindings {
        ensure!(
            expected.keys().cloned().collect::<BTreeSet<_>>() == roots,
            "Cached rename roots changed; reopen the file action"
        );
    }
    let mut namespaces = BTreeMap::new();
    let mut total = 0usize;
    for root in roots {
        let cached = load_cached_sources(
            &root,
            cache_root,
            installed_dir,
            request
                .expected_bindings
                .as_ref()
                .and_then(|bindings| bindings.get(&root))
                .map(String::as_str),
        )
        .await?;
        total = total
            .checked_add(serde_json::to_vec(&cached.loaded.profile)?.len())
            .and_then(|bytes| {
                cached
                    .loaded
                    .remote_documents
                    .values()
                    .try_fold(bytes, |total, document| {
                        total.checked_add(document.text.len())
                    })
            })
            .context("Cached rename namespace size overflow")?;
        ensure!(
            total <= 64 * 1024 * 1024,
            "Cached rename namespaces exceed the size limit"
        );
        namespaces.insert(root, cached);
    }
    let plan = super::profile_rename::plan_resolved_profile_rename(
        &directory, &request.path, &request.name, &request.protected_paths,
        |root| cached_rename_namespace(namespaces.get(root).context("Cached rename root is unavailable")?, cache_root, installed_dir),
    ).map_err(|_| anyhow::anyhow!("Rename is unavailable: check file references, source permissions, and module arguments; reload the sources"))?;
    let mut namespace_bindings = BTreeMap::new();
    let mut namespace_guards = BTreeMap::new();
    for (root, cached) in &namespaces {
        namespace_guards.insert(
            root.clone(),
            cached_rename_guard(cached, installed_dir, &plan, false)?,
        );
        load_cached_sources(root, cache_root, installed_dir, Some(&cached.binding)).await?;
        namespace_bindings.insert(root.clone(), cached.binding.clone());
    }
    ensure!(
        super::profile_file_management::roots(&directory)? == plan.profiles
            && super::profile_file_management::path_identity(&directory)? == directory_identity,
        "Cached rename roots changed; reopen the file action"
    );
    let result = CachedProfileRenamePlan {
        plan,
        namespace_bindings,
        directory_identity,
        namespace_guards,
    };
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Cached rename plan exceeds the size limit"
    );
    Ok(result)
}

pub async fn validate_cached_profile_rename_plan(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    plan: &CachedProfileRenamePlan,
    protected_paths: &[PathBuf],
) -> Result<()> {
    let name = plan
        .plan
        .destination
        .file_name()
        .and_then(|name| name.to_str())
        .context("Invalid cached rename destination")?;
    let request = CachedProfileRenameRequest {
        directory: plan.plan.directory.clone(),
        path: plan.plan.path.clone(),
        name: name.into(),
        protected_paths: protected_paths.into(),
        expected_bindings: Some(plan.namespace_bindings.clone()),
    };
    let current = plan_cached_profile_rename(cache_root, installed_dir, &request).await?;
    ensure!(
        current == *plan,
        "Cached rename sources or bindings changed; reopen the file action"
    );
    Ok(())
}

fn rename_path(path: &Path, plan: &super::profile_rename::ProfileRenamePlan) -> PathBuf {
    if path == plan.path {
        plan.destination.clone()
    } else {
        path.to_path_buf()
    }
}

fn cached_rename_guard(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
    plan: &super::profile_rename::ProfileRenamePlan,
    moved: bool,
) -> Result<CachedRenameNamespaceGuard> {
    let changed: BTreeSet<_> = plan
        .documents
        .iter()
        .filter(|document| {
            document.original != document.source || document.fingerprint.path == plan.path
        })
        .map(|document| document.fingerprint.path.clone())
        .collect();
    let normalize = |path: &Path| {
        if moved && path == plan.destination {
            plan.path.clone()
        } else {
            path.to_path_buf()
        }
    };
    let inputs = input_fingerprints(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
    )?;
    let mut guarded = BTreeMap::new();
    for (origin, fingerprint) in inputs {
        let local = !remote_cache::looks_like_url(&origin.to_string_lossy())
            && !origin.to_string_lossy().starts_with("ruleset:");
        let origin = if local {
            origin.canonicalize()?
        } else {
            origin
        };
        let origin = normalize(&origin);
        ensure!(
            guarded
                .insert(
                    origin.clone(),
                    (!changed.contains(&origin)).then_some(fingerprint)
                )
                .is_none(),
            "Cached rename input paths overlap"
        );
    }
    let mut digest = Sha256::new();
    digest.update(b"cached-file-rename-v1");
    digest.update(normalize(&cached.root).as_os_str().as_encoded_bytes());
    digest.update(cached.environment_binding.as_bytes());
    digest.update(serde_json::to_vec(plan)?);
    digest.update(serde_json::to_vec(&guarded)?);
    let error_ids = document_errors(&cached.loaded.profile)
        .into_iter()
        .map(|error| {
            // Error messages may contain file paths. Compare both sides using the
            // destination spelling, while retaining every other diagnostic detail.
            let error = if moved {
                error
            } else {
                error.replace(
                    plan.path.to_string_lossy().as_ref(),
                    plan.destination.to_string_lossy().as_ref(),
                )
            };
            hex::encode(Sha256::digest(error.as_bytes()))
        })
        .collect();
    Ok(CachedRenameNamespaceGuard {
        binding: hex::encode(digest.finalize()),
        error_ids,
    })
}

/// Verify a native rename before publishing runtime or startup bindings.
/// Identities for replaced documents are supplied by the native transaction;
/// unchanged documents must retain the identities bound in the original plan.
pub async fn validate_cached_profile_rename_result(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    envelope: &CachedProfileRenamePlan,
    identities: &BTreeMap<PathBuf, Option<[u64; 2]>>,
) -> Result<()> {
    let checked = async {
        let plan = &envelope.plan;
        let expected_documents: BTreeSet<_> = plan
            .documents
            .iter()
            .map(|document| rename_path(&document.fingerprint.path, plan))
            .collect();
        ensure!(
            identities.keys().cloned().collect::<BTreeSet<_>>() == expected_documents,
            "Native rename identities do not cover the planned sources"
        );
        let verify_files = || -> Result<()> {
            let metadata = std::fs::symlink_metadata(&plan.directory)?;
            ensure!(
                metadata.is_dir()
                    && plan.directory.canonicalize()? == plan.directory
                    && super::profile_file_management::path_identity(&plan.directory)?
                        == envelope.directory_identity,
                "Configuration directory changed"
            );
            let mut expected_roots: Vec<_> = plan
                .profiles
                .iter()
                .map(|path| rename_path(path, plan))
                .collect();
            expected_roots.sort();
            ensure!(
                super::profile_file_management::roots(&plan.directory)? == expected_roots,
                "Configuration roots changed"
            );
            ensure!(
                plan.destination.canonicalize()? == plan.destination,
                "Rename destination changed"
            );
            // A case-only rename can still resolve through the old spelling on
            // a case-insensitive volume; the directory listing above is exact.
            match std::fs::symlink_metadata(&plan.path) {
                Ok(_) => ensure!(
                    plan.path.canonicalize()? == plan.destination
                        && plan
                            .path
                            .file_name()
                            .zip(plan.destination.file_name())
                            .is_some_and(|(old, new)| old
                                .to_string_lossy()
                                .eq_ignore_ascii_case(&new.to_string_lossy())),
                    "Original rename path still exists"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            for document in &plan.documents {
                let path = rename_path(&document.fingerprint.path, plan);
                ensure!(
                    std::fs::symlink_metadata(&path)?.is_file() && path.canonicalize()? == path,
                    "Rename sources must be regular files"
                );
                let current = super::profile_file_management::fingerprint(
                    &path,
                    Some(document.source.as_bytes()),
                )?;
                ensure!(
                    identities.get(&path) == Some(&current.identity)
                        && (document.original != document.source
                            || current.identity == document.fingerprint.identity),
                    "Rename source identity changed"
                );
            }
            Ok(())
        };
        verify_files()?;
        ensure!(
            envelope
                .namespace_guards
                .keys()
                .eq(envelope.namespace_bindings.keys()),
            "Cached rename guard roots changed"
        );
        let expected_roots: BTreeSet<_> = plan
            .profiles
            .iter()
            .chain(&plan.protected_paths)
            .cloned()
            .collect();
        ensure!(
            envelope
                .namespace_guards
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>()
                == expected_roots,
            "Cached rename guard roots changed"
        );
        let mut bindings = BTreeMap::new();
        for (original, previous) in &envelope.namespace_guards {
            let root = rename_path(original, plan);
            let cached = load_cached_sources(&root, cache_root, installed_dir, None).await?;
            let current = cached_rename_guard(&cached, installed_dir, plan, true)?;
            ensure!(
                current.binding == previous.binding,
                "Cached rename dependencies changed"
            );
            ensure!(
                current.error_ids.is_subset(&previous.error_ids),
                "Cached rename introduces invalid declarations or references"
            );
            bindings.insert(root, cached.binding);
        }
        for (root, binding) in bindings {
            load_cached_sources(&root, cache_root, installed_dir, Some(&binding)).await?;
        }
        verify_files()?;
        Ok(())
    }
    .await;
    checked.map_err(|_: anyhow::Error| anyhow::anyhow!("Renamed configuration or cached dependencies changed; restore the files and reopen the file action"))
}

fn cached_rename_namespace(
    cached: &CachedSources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<super::profile_rename::ResolvedRenameNamespace> {
    let options = ParseOptions::default();
    let CachedEditorModules {
        parsed,
        instance_arguments,
        source_arguments,
        sources: module_sources,
    } = prepare_cached_editor_modules(&cached.root, installed_dir)?;
    let local = crate::profile::apply_profile_modules_with_source_arguments(
        parsed,
        &cached.root,
        &options,
        installed_dir,
        &instance_arguments,
        &source_arguments,
    )?;
    let mut paths = BTreeSet::from([cached.root.clone()]);
    paths.extend(
        local
            .expanded_includes
            .iter()
            .filter(|path| !remote_cache::looks_like_url(&path.to_string_lossy()))
            .cloned(),
    );
    paths.extend(
        module_sources
            .iter()
            .map(|declaration| declaration.source.path.clone()),
    );
    ensure!(
        paths.len() <= 128,
        "Cached rename sources exceed the file limit"
    );
    let mut snapshots = BTreeMap::new();
    let mut total = 0usize;
    for path in paths {
        let bytes = super::profile_import::read_file(&path)?;
        total = total
            .checked_add(bytes.len())
            .context("Cached rename source size overflow")?;
        ensure!(
            total <= 32 * 1024 * 1024,
            "Cached rename sources exceed the size limit"
        );
        snapshots.insert(path, bytes);
    }
    let discovery = super::profile_import::resolved_local_profile_dependencies(
        &cached.root,
        &cached.loaded.profile,
        &local,
        snapshots,
    )?;
    let protected: Vec<_> = [
        Some(cache_root),
        Some(cached.lease.root.as_path()),
        installed_dir,
    ]
    .into_iter()
    .flatten()
    .filter_map(|path| path.canonicalize().ok())
    .collect();
    let readonly_paths = discovery
        .documents
        .keys()
        .filter(|path| {
            path.canonicalize().is_ok_and(|path| {
                protected
                    .iter()
                    .any(|directory| path.starts_with(directory))
            })
        })
        .cloned()
        .collect();
    let readonly_documents = cached
        .loaded
        .remote_documents
        .iter()
        .map(|(url, document)| (PathBuf::from(url), document.text.to_string()))
        .collect();
    Ok(super::profile_rename::ResolvedRenameNamespace {
        discovery,
        profile: cached.loaded.profile.clone(),
        module_sources,
        readonly_paths,
        readonly_documents,
    })
}

fn resource_namespace(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
) -> Result<super::domain_set_editor::BoundResourceNamespace> {
    let inputs = input_fingerprints(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
    )?;
    let mut documents = BTreeMap::new();
    let mut total = 0usize;
    for (origin, fingerprint) in &inputs {
        if fingerprint == "missing" {
            continue;
        }
        let path = if let Some(url) = origin.to_string_lossy().strip_prefix("ruleset:") {
            remote_cache::cache_file(&cached.lease.root, "ruleset", url)
        } else if remote_cache::looks_like_url(&origin.to_string_lossy()) {
            remote_cache::cache_file(&cached.lease.root, "include", &origin.to_string_lossy())
        } else {
            origin.clone()
        };
        let path = path.canonicalize()?;
        let bytes = super::profile_import::read_rule_resource_file(&path)?;
        total = total
            .checked_add(bytes.len())
            .context("Resource editor source size overflow")?;
        ensure!(
            total <= crate::profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
            "Resource editor sources exceed the size limit"
        );
        let original = String::from_utf8(bytes).context("Resource editor sources must be UTF-8")?;
        documents.insert(
            path.clone(),
            crate::profile::PolicyFileEdit {
                path,
                source: original.clone(),
                original,
            },
        );
    }
    let remote_includes = cached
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
    Ok(super::domain_set_editor::BoundResourceNamespace {
        profile: cached.loaded.profile.clone(),
        remote_includes,
        documents: documents.into_values().collect(),
    })
}

pub(in crate::runtime) async fn resource_expand_options(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
    documents: &[crate::profile::PolicyFileEdit],
) -> Result<crate::profile::ExpandOptions> {
    let mut options = crate::profile::ExpandOptions {
        base_dir: cached.root.parent().unwrap_or(Path::new(".")).to_path_buf(),
        local_texts: documents
            .iter()
            .map(|document| (document.path.clone(), document.source.clone()))
            .collect(),
        ..Default::default()
    };
    for (origin, fingerprint) in input_fingerprints(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
    )? {
        if let Some(url) = origin.to_string_lossy().strip_prefix("ruleset:")
            && fingerprint != "missing"
        {
            options.remote_texts.insert(
                url.to_owned(),
                read_cached_rule_text(cached, url.to_owned()).await?,
            );
        }
    }
    Ok(options)
}

pub async fn read_cached_editable_rule_resource(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    request: &super::domain_set_editor::NestedRuleResourceReadRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.declaration.path,
        cache_root,
        installed_dir,
        expected_binding,
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let document = super::domain_set_editor::read_bound_rule_resource(&bound, request)?;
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
    request: &super::domain_set_editor::RuleResourceSourceRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.declaration.path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let sources = super::domain_set_editor::read_bound_rule_resource_sources(&bound, request)?;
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
    request: &super::domain_set_editor::NestedRuleResourceEditRequest,
) -> Result<Value> {
    let cached = load_cached_sources(
        &request.navigation.declaration.path,
        cache_root,
        installed_dir,
        Some(expected_binding),
    )
    .await?;
    let bound = resource_namespace(&cached, installed_dir)?;
    let document = super::domain_set_editor::read_bound_rule_resource(&bound, &request.navigation)?;
    let plan = super::domain_set_editor::plan_bound_rule_resource_edit(&bound, request)?;
    let candidate = super::domain_set_editor::bound_resource_candidate(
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
    result["source_environment_binding"] = cached.environment_binding.into();
    result["ruleset_name"] = serde_json::to_value(document.document.ruleset_name)?;
    Ok(result)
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
    for document in documents {
        ensure!(
            super::profile_import::read_rule_resource_file(&document.path)?
                == document.source.as_bytes(),
            "Resource editor sources changed; reopen the editor"
        );
    }
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
    ensure!(
        cached.environment_binding == environment_binding,
        "Resource editor sources changed; reopen the editor"
    );
    let options = resource_expand_options(&cached, installed_dir, documents).await?;
    validate_resource_namespace(&cached.loaded.profile, path, ruleset_name, &options)?;
    for document in documents {
        ensure!(
            super::profile_import::read_rule_resource_file(&document.path)?
                == document.source.as_bytes(),
            "Resource editor sources changed; reopen the editor"
        );
    }
    load_cached_sources(path, cache_root, installed_dir, Some(&cached.binding)).await?;
    Ok(())
}

fn validate_resource_namespace(
    profile: &Profile,
    path: &Path,
    ruleset_name: Option<&str>,
    options: &crate::profile::ExpandOptions,
) -> Result<()> {
    ensure!(
        resource_expansions(profile, path, options).all(|report| report
            .remote_refs
            .iter()
            .all(|reference| options.remote_texts.contains_key(reference))),
        "Rule resources are outside the bound cache; update the resources and reopen the editor"
    );
    if let Some(name) = ruleset_name {
        crate::profile::validate_ruleset_profile(profile, path, name, options)
            .map_err(anyhow::Error::msg)?;
    } else {
        ensure!(
            !crate::profile::validate_rulesets(profile, options)
                .iter()
                .any(|diagnostic| diagnostic.severity == crate::profile::Severity::Error),
            "Ruleset expansion failed; check references, cycles, and source limits"
        );
    }
    Ok(())
}

pub(in crate::runtime) fn resource_expansions<'a>(
    profile: &'a Profile,
    path: &'a Path,
    options: &'a crate::profile::ExpandOptions,
) -> impl Iterator<Item = crate::profile::ExpandReport> + 'a {
    let named = profile
        .sections_named("Ruleset")
        .filter(|section| !section.is_named_wildcard())
        .filter_map(move |section| {
            section.arg.as_deref().map(|name| {
                crate::profile::expand_set_reference(
                    profile,
                    "RULE-SET",
                    name,
                    section.line,
                    Some(path),
                    options,
                )
            })
        });
    let hosts = profile
        .sections_named("Host")
        .flat_map(|section| &section.entries)
        .filter_map(move |entry| {
            let (key, line, file) = match entry {
                crate::profile::Entry::KeyValue {
                    key, line, file, ..
                }
                | crate::profile::Entry::Named {
                    name: key,
                    line,
                    file,
                    ..
                } => (key, line, file),
                _ => return None,
            };
            crate::profile::host_set_reference(key).map(|(kind, reference)| {
                crate::profile::expand_set_reference(
                    profile,
                    kind,
                    reference,
                    *line,
                    file.as_deref(),
                    options,
                )
            })
        });
    std::iter::once_with(move || crate::profile::expand_profile_rules(profile, options))
        .chain(named)
        .chain(hosts)
}

pub(in crate::runtime) async fn load_cached_sources(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
) -> Result<CachedSources> {
    let root = path
        .canonicalize()
        .context("Configuration is unavailable")?;
    let original_root = fingerprint(path)?;
    let index = installed_dir.map(|dir| dir.join("index.json"));
    let original_index = index.as_deref().map(optional_fingerprint).transpose()?;
    let lease = CacheRead::open(cache_root).await?;
    let mut policy = remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let options = ParseOptions::default();
    let first = load(&root, &options, &lease.root, installed_dir, &policy).await?;
    let inputs = input_fingerprints(&first.profile, &root, &lease.root, installed_dir)
        .map_err(|_| anyhow::anyhow!("Cached configuration sources changed; reload the sources"))?;
    let second = load(&root, &options, &lease.root, installed_dir, &policy).await?;
    let current_inputs = input_fingerprints(&second.profile, &root, &lease.root, installed_dir)
        .map_err(|_| anyhow::anyhow!("Cached configuration sources changed; reload the sources"))?;
    ensure!(
        serde_json::to_value(&first.profile)? == serde_json::to_value(&second.profile)?
            && first.remote_documents == second.remote_documents
            && inputs == current_inputs
            && fingerprint(path)? == original_root
            && index.as_deref().map(optional_fingerprint).transpose()? == original_index,
        "Cached configuration sources changed; reload the sources"
    );
    let mut digest = Sha256::new();
    digest.update(serde_json::to_vec(&first.profile)?);
    digest.update(serde_json::to_vec(&inputs)?);
    digest.update(serde_json::to_vec(&original_index)?);
    digest.update(lease.root.as_os_str().as_encoded_bytes());
    let binding = hex::encode(digest.finalize());
    let mut environment = Sha256::new();
    environment.update(lease.root.as_os_str().as_encoded_bytes());
    environment.update(serde_json::to_vec(&original_index)?);
    let environment_binding = hex::encode(environment.finalize());
    ensure!(
        expected_binding.is_none_or(|expected| expected == binding),
        "Cached configuration sources changed; reload the sources"
    );
    Ok(CachedSources {
        root,
        loaded: first,
        binding,
        environment_binding,
        lease,
    })
}

async fn load(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    policy: &remote_cache::RemoteFetchPolicy,
) -> Result<remote_include::ProfileWithDocuments> {
    remote_include::load_profile_documents(
        path, options, cache_root, true, false, policy, installed_dir, None, true, false, false,
    )
    .await
    // Parser and loader contexts can contain source URLs or raw declarations.
    // This private editor error must be safe for native UI presentation.
    .map_err(|_| anyhow::anyhow!("Cached configuration sources are unavailable or invalid; update the resources and retry"))
}

pub(in crate::runtime) fn input_fingerprints(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<BTreeMap<PathBuf, String>> {
    input_fingerprints_with_resources(profile, root, cache_root, installed_dir, BTreeSet::new())
}

fn resolved_module_paths(root: &Path, installed_dir: Option<&Path>) -> Result<BTreeSet<PathBuf>> {
    let mut discovery = crate::profile::parse_file(root, &ParseOptions::default())?;
    if let Some(dir) = installed_dir {
        let catalog = crate::runtime::modules::ModuleCatalog::at(dir);
        catalog.merge_enabled_into_profile(&mut discovery)?;
        catalog.merge_enabled_local_into_profile(&mut discovery, root)?;
    }
    Ok(crate::profile::resolve_profile_module_sources(
        &discovery,
        root,
        &ParseOptions::default(),
        installed_dir,
    )?
    .into_iter()
    .map(|source| source.path)
    .collect())
}

fn input_fingerprints_with_resources(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    additional_resources: BTreeSet<String>,
) -> Result<BTreeMap<PathBuf, String>> {
    input_fingerprints_with_scope(
        profile,
        root,
        cache_root,
        installed_dir,
        additional_resources,
        false,
    )
}

fn input_fingerprints_with_scope(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    additional_resources: BTreeSet<String>,
    cache_content_only: bool,
) -> Result<BTreeMap<PathBuf, String>> {
    let mut paths = BTreeSet::from([root.to_path_buf()]);
    paths.extend(profile.expanded_includes.iter().cloned());
    for section in &profile.sections {
        paths.extend(section.file.iter().cloned());
        paths.extend(
            section
                .entries
                .iter()
                .filter_map(|entry| entry.file().cloned()),
        );
    }
    // Module parsing uses this synthetic origin; the resolved physical module
    // documents below are the inputs to fingerprint instead.
    paths.remove(Path::new("<string>"));
    // Include empty/overridden module documents, which may have no remaining
    // declarations in the merged profile.
    paths.extend(resolved_module_paths(root, installed_dir)?);
    ensure!(
        paths.len() <= 256,
        "Cached section exceeds the source limit"
    );
    let mut total = 0usize;
    let mut fingerprints: BTreeMap<PathBuf, String> = paths
        .into_iter()
        .map(|path| {
            let physical = if remote_cache::looks_like_url(&path.to_string_lossy()) {
                remote_cache::cache_file(cache_root, "include", &path.to_string_lossy())
            } else {
                path.clone()
            };
            let bytes = super::profile_import::read_file(&physical)?;
            total = total
                .checked_add(bytes.len())
                .context("Cached source size overflow")?;
            ensure!(
                total <= 64 * 1024 * 1024,
                "Cached section exceeds the size limit"
            );
            let value =
                if cache_content_only && remote_cache::looks_like_url(&path.to_string_lossy()) {
                    hex::encode(Sha256::digest(&bytes))
                } else {
                    fingerprint_bytes(&physical, &bytes)?
                };
            Ok((path, value))
        })
        .collect::<Result<_>>()?;
    let mut resources: BTreeSet<String> = crate::profile::collect_remote_rulesets(
        profile,
        crate::profile::DEFAULT_RULESET_UPDATE_INTERVAL,
    )
    .into_iter()
    .map(|resource| resource.url)
    .collect();
    resources.extend(additional_resources);
    let expand_options = crate::profile::ExpandOptions {
        base_dir: root.parent().unwrap_or(Path::new(".")).to_path_buf(),
        ..Default::default()
    };
    for report in resource_expansions(profile, root, &expand_options) {
        resources.extend(
            report
                .remote_rulesets
                .into_iter()
                .map(|resource| resource.url),
        );
    }
    for section in profile
        .sections_named("Ruleset")
        .filter(|section| !section.is_named_wildcard())
    {
        let Some(name) = section.arg.as_deref() else {
            continue;
        };
        let source =
            crate::profile::profile_section_view_source(profile, "Ruleset", Some(name), None)
                .map_err(anyhow::Error::msg)?;
        resources.extend(
            crate::profile::ruleset_profile_entries(&source, name)
                .map_err(anyhow::Error::msg)?
                .into_iter()
                .filter_map(|entry| entry.definition)
                .filter(|definition| {
                    matches!(definition.rule_type.as_str(), "RULE-SET" | "DOMAIN-SET")
                })
                .filter_map(|definition| definition.value)
                .filter(|value| remote_cache::looks_like_url(value)),
        );
    }
    ensure!(
        resources.len() <= 512,
        "Cached section exceeds the source limit"
    );
    let mut seen_resources = BTreeSet::new();
    while let Some(resource) = resources.pop_first() {
        if !seen_resources.insert(resource.clone()) {
            continue;
        }
        ensure!(
            fingerprints.len() < 512,
            "Cached section exceeds the source limit"
        );
        let path = remote_cache::cache_file(cache_root, "ruleset", &resource);
        let fingerprint = match remote_cache::read_bounded_bytes(
            &path,
            crate::profile::DEFAULT_MAX_RULESET_SOURCE_BYTES,
            true,
        ) {
            Ok(bytes) => {
                total = total
                    .checked_add(bytes.len())
                    .context("Cached source size overflow")?;
                ensure!(
                    total <= crate::profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
                    "Cached section exceeds the size limit"
                );
                if let Ok(source) = std::str::from_utf8(&bytes) {
                    resources.extend(
                        crate::profile::ruleset_resource_entries(source)
                            .map_err(anyhow::Error::msg)?
                            .into_iter()
                            .filter_map(|entry| entry.definition)
                            .filter(|definition| {
                                matches!(definition.rule_type.as_str(), "RULE-SET" | "DOMAIN-SET")
                            })
                            .filter_map(|definition| definition.value)
                            .filter(|value| remote_cache::looks_like_url(value)),
                    );
                    resources.retain(|value| !seen_resources.contains(value));
                    ensure!(
                        resources.len() + seen_resources.len() <= 512,
                        "Cached section exceeds the source limit"
                    );
                }
                if cache_content_only {
                    hex::encode(Sha256::digest(&bytes))
                } else {
                    fingerprint_bytes(&path, &bytes)?
                }
            }
            Err(error)
                if !path.try_exists()?
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                "missing".into()
            }
            Err(error) => return Err(error),
        };
        fingerprints.insert(PathBuf::from(format!("ruleset:{resource}")), fingerprint);
    }
    Ok(fingerprints)
}

pub async fn read_cached_rule_resource(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: &str,
    request: &crate::runtime::RuleResourceViewRequest,
) -> Result<crate::runtime::RuleResourceDocument> {
    let cached =
        load_cached_sources(path, cache_root, installed_dir, Some(expected_binding)).await?;
    let read = |value: String| read_cached_rule_text(&cached, value);
    let document = super::domain_set_editor::read_snapshot_rule_resource(
        &cached.loaded.profile,
        request,
        read,
    )
    .await?;
    // Selected descendants may not occur directly in the profile's resource
    // inventory. Re-read their complete chain before publishing the result.
    let verified = super::domain_set_editor::read_snapshot_rule_resource(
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

async fn read_cached_rule_text(cached: &CachedSources, value: String) -> Result<String> {
    let options = remote_cache::RemoteCacheOptions {
        cache_dir: cached.lease.root.clone(),
        cache_only: true,
        cache_writes: false,
        redact_resource_urls: true,
        ..Default::default()
    };
    let mut policy = remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let (content, _) = remote_cache::load_text_with_policy(
        &value,
        cached.root.parent().unwrap_or(Path::new(".")),
        "ruleset",
        "ruleset",
        std::time::Duration::MAX,
        &options,
        &policy,
    )
    .await
    .map_err(|_| anyhow::anyhow!("Remote rule resource is unavailable; reload the sources"))?;
    Ok(content)
}

/// Cross from a revalidated physical resource chain into an owned cache view.
/// Local ancestors remain editable; the returned descendant is always read-only.
pub async fn read_cached_local_rule_resource(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    request: &crate::runtime::LocalRuleResourceSnapshotRequest,
) -> Result<crate::runtime::LocalRuleResourceSnapshotDocument> {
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
    request: &crate::runtime::LocalRuleResourceSnapshotRequest,
) -> Result<crate::runtime::LocalRuleResourceSnapshotDocument> {
    use super::domain_set_editor::{
        follow_snapshot_rule_resource, local_remote_reference_with_namespace,
    };
    let mut navigation = request.navigation.clone();
    navigation.declaration.installed_dir = installed_dir.map(Path::to_path_buf);
    let request = crate::runtime::LocalRuleResourceSnapshotRequest {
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
    Ok(crate::runtime::LocalRuleResourceSnapshotDocument {
        document,
        binding,
        local_selections: local.local_selections,
    })
}

pub(in crate::runtime) fn fingerprint_bytes(path: &Path, bytes: &[u8]) -> Result<String> {
    let canonical = path.canonicalize()?;
    let identity = super::profile_file_management::path_identity(path)?;
    let mut digest = Sha256::new();
    digest.update(canonical.as_os_str().as_encoded_bytes());
    for part in identity.into_iter().flatten() {
        digest.update(part.to_le_bytes());
    }
    digest.update(bytes);
    Ok(hex::encode(digest.finalize()))
}

fn fingerprint(path: &Path) -> Result<String> {
    fingerprint_bytes(path, &super::profile_import::read_file(path)?)
}

fn optional_fingerprint(path: &Path) -> Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(_) => fingerprint(path).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn editor_keystore_selections_preserve_distinct_unicode_names_and_bind_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let source = "[Keystore]\n\u{c4}Key = type=p12,base64=bW9jaw==\n\u{e4}Key = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, source).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::keystore_profile_entries(source)
            .unwrap()
            .remove(0);
        let draft = EditorKeystoreDraft {
            expected_binding: sources.binding().into(),
            sources: Vec::new(),
            steps: vec![EditorKeystoreDraftStep::Rename {
                path: root.clone(),
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Renamed".into(),
            }],
        };
        let values = vec![
            Some(" \u{c4}KEY ".into()),
            Some("\u{e4}Key".into()),
            Some("Unknown".into()),
            Some(String::new()),
            None,
        ];
        let resolved = sources
            .resolve_keystore_draft_selections(&draft, 0, values.clone())
            .await
            .unwrap();
        assert_eq!(
            resolved,
            vec![
                Some("Renamed".into()),
                values[1].clone(),
                values[2].clone(),
                values[3].clone(),
                None
            ]
        );
        assert_eq!(
            sources
                .resolve_keystore_draft_selections(&draft, 1, values.clone())
                .await
                .unwrap(),
            values
        );
        assert!(
            sources
                .resolve_keystore_draft_selections(&draft, 2, Vec::new())
                .await
                .is_err()
        );
        assert!(
            sources
                .resolve_keystore_draft_selections(&draft, 0, vec![None; 129])
                .await
                .is_err()
        );
        fs::write(&root, format!("{source}# external\n")).unwrap();
        assert!(
            sources
                .resolve_keystore_draft_selections(&draft, 0, Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn editor_keystore_ordered_steps_compose_rename_update_and_node_insertion() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let text = "# keep\r\n[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n[MITM]\r\nca-keystore-name = CA\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        fs::write(&root, text).unwrap();
        let root = root.canonicalize().unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let key = crate::profile::keystore_profile_entries(text)
            .unwrap()
            .remove(0);
        let material_update = || crate::profile::KeystoreProfileMutation::Update {
            line: key.line,
            expected_raw_line: key.raw_line.clone(),
            definition: crate::profile::parse_keystore_definition(
                "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
            )
            .unwrap(),
        };
        for legacy in [false, true] {
            let mut draft = EditorKeystoreDraft {
                expected_binding: sources.binding().into(),
                sources: if legacy {
                    vec![EditorKeystoreDraftSource {
                        path: root.clone(),
                        original: text.into(),
                        mutations: vec![material_update()],
                    }]
                } else {
                    Vec::new()
                },
                steps: if legacy {
                    Vec::new()
                } else {
                    vec![EditorKeystoreDraftStep::Mutation {
                        path: root.clone(),
                        mutation: material_update(),
                    }]
                },
            };
            let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
            let entry = crate::profile::keystore_profile_entries(
                &candidate
                    .iter()
                    .find(|document| document.path == root)
                    .unwrap()
                    .source,
            )
            .unwrap()
            .remove(0);
            draft.steps.push(EditorKeystoreDraftStep::Rename {
                path: root.clone(),
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "NewCA".into(),
            });
            let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
            let entry = crate::profile::keystore_profile_entries(
                &candidate
                    .iter()
                    .find(|document| document.path == root)
                    .unwrap()
                    .source,
            )
            .unwrap()
            .remove(0);
            assert_eq!(entry.name, "NewCA");
            draft.steps.push(EditorKeystoreDraftStep::Mutation {
                path: root.clone(),
                mutation: crate::profile::KeystoreProfileMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: crate::profile::parse_keystore_definition(
                        "type=p12,base64=bW9jay1maW5hbA==,password=mock-pass",
                    )
                    .unwrap(),
                },
            });
            let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
            let entry = crate::profile::keystore_profile_entries(
                &candidate
                    .iter()
                    .find(|document| document.path == root)
                    .unwrap()
                    .source,
            )
            .unwrap()
            .remove(0);
            draft.steps.push(EditorKeystoreDraftStep::Rename {
                path: root.clone(),
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "FinalCA".into(),
            });
            let preview = sources.preview_keystore_draft(Some(&draft)).await.unwrap();
            assert_eq!(
                preview["client_certificate_names"],
                serde_json::json!(["FinalCA"])
            );
            let mut definition = crate::profile::proxy_profile_entries(text)
                .unwrap()
                .remove(0)
                .definition
                .unwrap();
            definition
                .parameters
                .push(("test-timeout".into(), "7".into()));
            let plan = sources
                .plan_proxy_keystore_edit(
                    EditorProxySaveDraft::Proxy {
                        proxy_path: root.clone(),
                        mutation: ProxyDraftMutation::Add {
                            name: "Added".into(),
                            definition,
                        },
                    },
                    &draft,
                    true,
                )
                .await
                .unwrap();
            let document = plan
                .documents
                .iter()
                .find(|document| document.path == root)
                .unwrap();
            assert_eq!(document.original, text);
            let proxies = crate::profile::proxy_profile_entries(&document.source).unwrap();
            assert_eq!(proxies.len(), 2);
            for proxy in &proxies {
                assert!(proxy.raw_line.contains("client-cert=FinalCA"));
            }
            assert!(
                proxies
                    .iter()
                    .find(|proxy| proxy.name == "Added")
                    .unwrap()
                    .raw_line
                    .contains("test-timeout=7")
            );
            assert!(document.source.contains("ca-keystore-name = FinalCA\r\n"));
            assert!(document.source.contains("bW9jay1maW5hbA=="));
            assert!(document.source.starts_with("# keep\r\n"));
            verify_editor_proxy_keystore_edit(
                &plan,
                super::super::profile_source_edit::ProfileSourceEditPhase::Original,
                false,
            )
            .await
            .unwrap();
            assert_eq!(fs::read_to_string(&root).unwrap(), text);
        }
    }

    #[tokio::test]
    async fn editor_keystore_ordered_rename_only_rejects_readonly_stale_and_oversized_steps() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/shared";
        let text = format!(
            "[Proxy]\n#!include {url}\n[Keystore]\nCA = type=p12,base64=bW9jaw==\nOther = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &text).unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Proxy]\nRemote = https,tls.example.test,443,client-cert=CA\n",
        );
        let remote_bytes = fs::read(&remote).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entries = crate::profile::keystore_profile_entries(&text).unwrap();
        let step = |entry: &crate::profile::KeystoreProfileEntry, name: &str| {
            EditorKeystoreDraftStep::Rename {
                path: root.clone(),
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: name.into(),
            }
        };
        let mut draft = EditorKeystoreDraft {
            expected_binding: sources.binding().into(),
            sources: Vec::new(),
            steps: vec![step(&entries[0], "NewCA")],
        };
        assert!(sources.keystore_draft_documents(&draft).await.is_err());
        draft.steps = vec![step(&entries[1], "NewOther")];
        assert_eq!(
            sources.preview_keystore_draft(Some(&draft)).await.unwrap()["client_certificate_names"],
            serde_json::json!(["CA", "NewOther"])
        );
        draft.steps.push(step(&entries[1], "Again"));
        assert!(sources.keystore_draft_documents(&draft).await.is_err());
        draft.steps = (0..257).map(|_| step(&entries[1], "Other")).collect();
        assert!(draft.validate_input().is_err());
        draft.steps = vec![step(&entries[1], "NewOther")];
        draft.expected_binding = "stale".into();
        assert!(sources.keystore_draft_documents(&draft).await.is_err());
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        assert_eq!(fs::read(&remote).unwrap(), remote_bytes);
    }

    #[tokio::test]
    async fn editor_keystore_draft_rename_uses_staged_material_and_local_references() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let keys = fixture.0.join("Keys.dconf");
        let cache = fixture.0.join("cache");
        let root_text = "[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n[Keystore]\r\n#!include Keys.dconf\r\n[MITM]\r\nca-keystore-name = CA\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let key_text = "[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n";
        fs::write(&root, root_text).unwrap();
        fs::write(&keys, key_text).unwrap();
        let root = root.canonicalize().unwrap();
        let keys = keys.canonicalize().unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::keystore_profile_entries(key_text)
            .unwrap()
            .remove(0);
        let draft = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: keys.clone(),
                original: key_text.into(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: crate::profile::parse_keystore_definition(
                        "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
                    )
                    .unwrap(),
                }],
            }],
        };
        let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
        let key_candidate = candidate
            .iter()
            .find(|document| document.path == keys)
            .unwrap();
        let edited = crate::profile::keystore_profile_entries(&key_candidate.source)
            .unwrap()
            .remove(0);
        let plan = sources
            .plan_keystore_draft_rename(&draft, &keys, edited.line, &edited.raw_line, "NewCA")
            .await
            .unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        assert!(!plan.external_references);
        let updated_key = plan
            .documents
            .iter()
            .find(|document| document.path == keys)
            .unwrap();
        assert_eq!(updated_key.original, key_candidate.source);
        let renamed = crate::profile::keystore_profile_entries(&updated_key.source)
            .unwrap()
            .remove(0);
        assert_eq!(renamed.name, "NewCA");
        assert!(renamed.raw_line.contains("bW9jay1uZXc="));
        assert_eq!(
            renamed.raw_line.split_once('=').unwrap().1,
            edited.raw_line.split_once('=').unwrap().1
        );
        let updated_root = plan
            .documents
            .iter()
            .find(|document| document.path == root)
            .unwrap();
        assert!(updated_root.source.contains("client-cert=NewCA\r\n"));
        assert!(updated_root.source.contains("ca-keystore-name = NewCA\r\n"));
        assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
        assert_eq!(fs::read_to_string(&keys).unwrap(), key_text);
        assert!(
            sources
                .plan_keystore_draft_rename(&draft, &keys, edited.line, "stale", "NewCA")
                .await
                .is_err()
        );
        fs::write(&root, format!("{root_text}# external\r\n")).unwrap();
        assert!(
            sources
                .plan_keystore_draft_rename(&draft, &keys, edited.line, &edited.raw_line, "NewCA")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn editor_keystore_draft_rename_rejects_readonly_consumers_and_staged_collisions() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/shared";
        let text = format!(
            "[Proxy]\n#!include {url}\n[Keystore]\nCA = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &text).unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Proxy]\nRemote = https,tls.example.test,443,client-cert=CA\n",
        );
        let root = root.canonicalize().unwrap();
        let original_remote = fs::read(&remote).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let draft = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: root.clone(),
                original: text.clone(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                    name: "Other".into(),
                    definition: crate::profile::parse_keystore_definition(
                        "type=p12,base64=bW9jay1uZXc=",
                    )
                    .unwrap(),
                }],
            }],
        };
        let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
        let document = candidate
            .iter()
            .find(|document| document.path == root)
            .unwrap();
        let entries = crate::profile::keystore_profile_entries(&document.source).unwrap();
        let ca = entries.iter().find(|entry| entry.name == "CA").unwrap();
        for name in ["NewCA", "Other"] {
            let error = sources
                .plan_keystore_draft_rename(&draft, &root, ca.line, &ca.raw_line, name)
                .await
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                "Keystore draft rename is unavailable; check editable sources, name conflicts and read-only references; reload"
            );
        }
        let other = entries.iter().find(|entry| entry.name == "Other").unwrap();
        let plan = sources
            .plan_keystore_draft_rename(&draft, &root, other.line, &other.raw_line, "NewOther")
            .await
            .unwrap();
        assert!(plan.external_references);
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 0);
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        assert_eq!(fs::read(&remote).unwrap(), original_remote);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_combined_save_plans_shared_keystore_and_guards_publication_and_restore() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/shared";
        let text = format!(
            "# keep\r\n[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n#!include {url}\r\n[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n[Rule]\r\nFINAL,DIRECT\r\n"
        );
        fs::write(&root, &text).unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Proxy]\nRemote = https,remote.example.test,443,client-cert=CA\n",
        );
        let remote_original = fs::read(&remote).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(&text)
            .unwrap()
            .remove(0);
        let request = || EditorProxySaveDraft::Proxy {
            proxy_path: root.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                definition: entry.definition.clone().unwrap(),
            },
        };
        let key = crate::profile::keystore_profile_entries(&text)
            .unwrap()
            .remove(0);
        let draft = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: root.clone(),
                original: text.clone(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: key.line,
                    expected_raw_line: key.raw_line.clone(),
                    definition: crate::profile::parse_keystore_definition(
                        "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
                    )
                    .unwrap(),
                }],
            }],
        };
        let preview = sources
            .plan_proxy_keystore_edit(request(), &draft, false)
            .await
            .unwrap();
        assert_eq!(preview.shared_references.len(), 1);
        assert_eq!(preview.shared_references[0].owner_name, "Remote");
        assert!(
            verify_editor_proxy_keystore_edit(&preview, ProfileSourceEditPhase::Original, false)
                .await
                .is_err()
        );
        let plan = sources
            .plan_proxy_keystore_edit(request(), &draft, true)
            .await
            .unwrap();
        verify_editor_proxy_keystore_edit(&plan, ProfileSourceEditPhase::Original, false)
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        let mut invalid = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: root.clone(),
                original: text.clone(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Delete {
                    line: key.line,
                    expected_raw_line: key.raw_line,
                }],
            }],
        };
        assert!(
            sources
                .plan_proxy_keystore_edit(request(), &invalid, true)
                .await
                .is_err()
        );
        invalid.expected_binding = "stale".into();
        assert!(
            sources
                .plan_proxy_keystore_edit(request(), &invalid, true)
                .await
                .is_err()
        );
        let mut published = Vec::new();
        for document in plan
            .documents
            .iter()
            .filter(|document| document.original != document.source)
        {
            let stage = document.path.with_extension("published.tmp");
            fs::write(&stage, &document.source).unwrap();
            fs::rename(&stage, &document.path).unwrap();
            published.push(PublishedProfileSource {
                path: document.path.clone(),
                identity: super::super::profile_file_management::fingerprint(&document.path, None)
                    .unwrap()
                    .identity
                    .unwrap(),
            });
        }
        verify_editor_proxy_keystore_edit(
            &plan,
            ProfileSourceEditPhase::Published(&published),
            false,
        )
        .await
        .unwrap();
        let mut restored = Vec::new();
        for document in plan
            .documents
            .iter()
            .filter(|document| document.original != document.source)
        {
            let stage = document.path.with_extension("restored.tmp");
            fs::write(&stage, &document.original).unwrap();
            fs::rename(&stage, &document.path).unwrap();
            restored.push(PublishedProfileSource {
                path: document.path.clone(),
                identity: super::super::profile_file_management::fingerprint(&document.path, None)
                    .unwrap()
                    .identity
                    .unwrap(),
            });
        }
        let recovery = verify_editor_proxy_keystore_edit(
            &plan,
            ProfileSourceEditPhase::Restored(&restored),
            false,
        )
        .await
        .unwrap();
        let fresh = EditorTestSources::load(&root, &cache, None, recovery["binding"].as_str())
            .await
            .unwrap();
        let mut retry = draft;
        retry.expected_binding = fresh.binding().into();
        let retry_plan = fresh
            .plan_proxy_keystore_edit(request(), &retry, true)
            .await
            .unwrap();
        verify_editor_proxy_keystore_edit(&retry_plan, ProfileSourceEditPhase::Original, false)
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        assert_eq!(fs::read(&remote).unwrap(), remote_original);
    }

    #[tokio::test]
    async fn editor_combined_save_add_copy_and_new_section_preserve_shared_scope_and_eof() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let text = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\n[Keystore]\nKey = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let key = crate::profile::keystore_profile_entries(text)
            .unwrap()
            .remove(0);
        let draft = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: root.clone(),
                original: text.into(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: key.line,
                    expected_raw_line: key.raw_line,
                    definition: crate::profile::parse_keystore_definition(
                        "type=openssh-private-key,base64=bW9jay1uZXc=",
                    )
                    .unwrap(),
                }],
            }],
        };
        for mutation in [
            ProxyDraftMutation::Add {
                name: "Added".into(),
                definition: entry.definition.clone().unwrap(),
            },
            ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copied".into(),
                definition: entry.definition.unwrap(),
            },
        ] {
            let node = || EditorProxySaveDraft::Proxy {
                proxy_path: root.clone(),
                mutation: mutation.clone(),
            };
            let preview = sources
                .plan_proxy_keystore_edit(node(), &draft, false)
                .await
                .unwrap();
            assert_eq!(preview.shared_references.len(), 1);
            assert_eq!(preview.shared_references[0].owner_name, "Local");
            assert!(
                verify_editor_proxy_keystore_edit(
                    &preview,
                    super::super::profile_source_edit::ProfileSourceEditPhase::Original,
                    false
                )
                .await
                .is_err()
            );
            let plan = sources
                .plan_proxy_keystore_edit(node(), &draft, true)
                .await
                .unwrap();
            verify_editor_proxy_keystore_edit(
                &plan,
                super::super::profile_source_edit::ProfileSourceEditPhase::Original,
                false,
            )
            .await
            .unwrap();
        }
        let eof = "# keep\r\n[Keystore]\r\nKey = type=openssh-private-key,base64=bW9jaw==";
        fs::write(&root, eof).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let key = crate::profile::keystore_profile_entries(eof)
            .unwrap()
            .remove(0);
        let draft = EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: root.clone(),
                original: eof.into(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: key.line,
                    expected_raw_line: key.raw_line,
                    definition: crate::profile::parse_keystore_definition(
                        "type=openssh-private-key,base64=bW9jay1uZXc=",
                    )
                    .unwrap(),
                }],
            }],
        };
        let node = EditorProxySaveDraft::Proxy {
            proxy_path: root.clone(),
            mutation: ProxyDraftMutation::Add {
                name: "Added".into(),
                definition: crate::profile::parse_proxy_definition("reject").unwrap(),
            },
        };
        let plan = sources
            .plan_proxy_keystore_edit(node, &draft, false)
            .await
            .unwrap();
        assert!(plan.documents[0].source.contains("[Proxy]"));
        assert!(plan.documents[0].source.contains("bW9jay1uZXc="));
        assert!(
            plan.documents[0]
                .source
                .starts_with("# keep\r\n[Keystore]\r\n")
        );
        verify_editor_proxy_keystore_edit(
            &plan,
            super::super::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), eof);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tailscale_graph_authorization_checks_virtual_source_ownership() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::{
            BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let leaf = fixture.0.join("Tunnel.conf");
        let cache = fixture.0.join("cache");
        let text = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        fs::write(&leaf, "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let prepared =
            super::super::profile_unlink_transaction::prepare_copied_named_tunnel_proxy_graph(
                &root,
                &root,
                &cache,
                None,
                entry.definition.clone().unwrap(),
            )
            .await
            .unwrap();
        let graph = std::sync::Arc::new(prepared.graph);
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let dependency = EditorNamedTunnelDraft {
            draft: BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding.clone(),
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition: prepared.definition.clone(),
                },
                tunnel_sources: Vec::new(),
                acknowledge_shared_references: false,
            },
            original_name: None,
            copy_graph: Some(graph.clone()),
        };
        let candidate = sources
            .named_tunnel_draft_namespace(&prepared.definition, dependency, None)
            .await
            .unwrap();
        sources
            .validate_tailscale_authorization_source(
                &root,
                &prepared.definition,
                &candidate.profile,
                Some(&graph),
            )
            .await
            .unwrap();
        assert!(
            sources
                .validate_tailscale_authorization_source(
                    &root,
                    &prepared.definition,
                    &candidate.profile,
                    None
                )
                .await
                .is_err()
        );
        let mut foreign = candidate.profile.clone();
        let name = &prepared.sources.sources.name;
        let section = foreign
            .sections
            .iter_mut()
            .find(|section| section.name == "Tailscale" && section.arg.as_ref() == Some(name))
            .unwrap();
        section.file = Some(leaf.canonicalize().unwrap());
        assert!(
            sources
                .validate_tailscale_authorization_source(
                    &root,
                    &prepared.definition,
                    &foreign,
                    Some(&graph)
                )
                .await
                .is_err()
        );
        assert!(
            sources
                .validate_tailscale_authorization_source(
                    &leaf,
                    &prepared.definition,
                    &candidate.profile,
                    Some(&graph)
                )
                .await
                .is_err()
        );
        let target = &graph.graph().new_documents[0].path;
        assert!(!target.exists());
        fs::write(target, "foreign").unwrap();
        assert!(
            sources
                .validate_tailscale_authorization_source(
                    &root,
                    &prepared.definition,
                    &candidate.profile,
                    Some(&graph)
                )
                .await
                .is_err()
        );
        fs::remove_file(target).unwrap();
        sources
            .validate_tailscale_authorization_source(
                &root,
                &prepared.definition,
                &candidate.profile,
                Some(&graph),
            )
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
    }

    #[tokio::test]
    async fn tailscale_identity_save_candidate_preserves_joint_source_guards() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
        for (with_keystore, independent_copy) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let fixture = Fixture::new();
            let root = fixture.0.join("Root.conf");
            let cache = fixture.0.join("cache");
            let text = "[Proxy]\nLocal = tailscale,section-name=mock-tunnel\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[Tailscale mock-tunnel]\ninteractive-login=true\ncontrol-url=https://control.example.test\nhostname=mock-before\n[Rule]\nFINAL,DIRECT\n";
            fs::write(&root, text).unwrap();
            let sources = EditorTestSources::load(&root, &cache, None, None)
                .await
                .unwrap();
            let entry = crate::profile::proxy_profile_entries(text)
                .unwrap()
                .remove(0);
            let original_definition = entry.definition.unwrap();
            let definition = if independent_copy {
                super::super::named_tunnel_proxy_sources::prepare_copied_named_tunnel_proxy(
                    &root,
                    &root,
                    &cache,
                    None,
                    original_definition.clone(),
                )
                .await
                .unwrap()
                .draft
                .definition
            } else {
                original_definition
            };
            let context = read_cached_named_tunnel_proxy_sources(
                &root,
                &root,
                &cache,
                None,
                &definition,
                Some(sources.binding()),
            )
            .await
            .unwrap();
            let node = || EditorProxySaveDraft::NamedTunnel {
                original_name: independent_copy.then(|| "mock-tunnel".into()),
                draft: super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft {
                    profile_path: root.clone(),
                    proxy_path: root.clone(),
                    installed_dir: None,
                    expected_binding: context.sources.binding.clone(),
                    mutation: if independent_copy {
                        ProxyDraftMutation::Duplicate {
                            line: entry.line,
                            expected_raw_line: entry.raw_line.clone(),
                            name: "Independent".into(),
                            definition: definition.clone(),
                        }
                    } else {
                        ProxyDraftMutation::Update {
                            line: entry.line,
                            expected_raw_line: entry.raw_line.clone(),
                            definition: definition.clone(),
                        }
                    },
                    tunnel_sources: vec![NamedTunnelSourceDraft {
                        path: context.sources.tunnel_sources[0].path.clone(),
                        section: "Tailscale".into(),
                        name: context.sources.name.clone(),
                        changes: vec![crate::profile::ProfileValueChange {
                            key: "hostname".into(),
                            expected_value: "mock-before".into(),
                            value: Some("mock-after".into()),
                        }],
                        declarations: vec![],
                        blocks: vec![],
                    }],
                    acknowledge_shared_references: false,
                },
            };
            let keystore =
                with_keystore.then(|| keystore_test_draft(sources.binding(), &root, text));
            let (plan, candidate) = sources
                .plan_tailscale_identity_save(node(), keystore.as_ref(), false)
                .await
                .unwrap();
            crate::runtime::outbound::tailscale::config_from_profile(
                &candidate.profile,
                &context.sources.name,
            )
            .unwrap();
            let selected = candidate
                .profile
                .sections_named("Tailscale")
                .find(|section| section.arg.as_deref() == Some(context.sources.name.as_str()))
                .unwrap();
            assert!(selected.entries.iter().any(|entry| matches!(entry,
                crate::profile::Entry::KeyValue { key, value, .. } if key == "hostname" && value == "mock-after")));
            assert_eq!(
                plan.sections[0].arg.as_deref(),
                Some(context.sources.name.as_str())
            );
            if independent_copy {
                assert_ne!(context.sources.name, "mock-tunnel");
                let original = candidate
                    .profile
                    .sections_named("Tailscale")
                    .find(|section| section.arg.as_deref() == Some("mock-tunnel"))
                    .unwrap();
                assert!(original.entries.iter().any(|entry| matches!(entry,
                    crate::profile::Entry::KeyValue { key, value, .. } if key == "hostname" && value == "mock-before")));
                assert!(
                    plan.documents
                        .iter()
                        .any(|document| document.source.contains("Independent = tailscale"))
                );
            }
            assert_eq!(fs::read_to_string(&root).unwrap(), text);
            assert_eq!(
                plan.documents
                    .iter()
                    .any(|doc| doc.source.contains("DraftKey = ")),
                with_keystore
            );
            let empty = EditorKeystoreDraft {
                expected_binding: sources.binding().into(),
                sources: vec![],
                steps: vec![],
            };
            assert!(
                sources
                    .plan_tailscale_identity_save(node(), Some(&empty), false)
                    .await
                    .is_err()
            );
            let unrelated = fixture.0.join("Other.conf");
            fs::write(&unrelated, text).unwrap();
            let mut wrong_root = node();
            if let EditorProxySaveDraft::NamedTunnel { draft, .. } = &mut wrong_root {
                draft.profile_path = unrelated;
            }
            assert!(
                sources
                    .plan_tailscale_identity_save(wrong_root, keystore.as_ref(), false)
                    .await
                    .is_err()
            );
            for restored in [false, true] {
                let mut identities = Vec::new();
                for doc in plan
                    .documents
                    .iter()
                    .filter(|doc| doc.original != doc.source)
                {
                    let stage = doc.path.with_extension("stage");
                    fs::write(&stage, if restored { &doc.original } else { &doc.source }).unwrap();
                    fs::rename(&stage, &doc.path).unwrap();
                    identities.push(PublishedProfileSource {
                        path: doc.path.clone(),
                        identity: super::super::profile_file_management::fingerprint(
                            &doc.path, None,
                        )
                        .unwrap()
                        .identity
                        .unwrap(),
                    });
                }
                let phase = if restored {
                    ProfileSourceEditPhase::Restored(&identities)
                } else {
                    ProfileSourceEditPhase::Published(&identities)
                };
                verify_editor_proxy_keystore_edit(&plan, phase, false)
                    .await
                    .unwrap();
                fs::write(&root, "# external modification\n").unwrap();
                let phase = if restored {
                    ProfileSourceEditPhase::Restored(&identities)
                } else {
                    ProfileSourceEditPhase::Published(&identities)
                };
                assert!(
                    verify_editor_proxy_keystore_edit(&plan, phase, false)
                        .await
                        .is_err()
                );
            }
        }
    }

    #[tokio::test]
    async fn editor_combined_save_preserves_named_tunnel_guards_and_managed_node_ownership() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let key = "01".repeat(32);
        let text = format!(
            "[Proxy]\nLocal = wireguard,section-name=mock-tunnel\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[WireGuard mock-tunnel]\nprivate-key={key}\nself-ip=192.0.2.2\nmtu=1280\npeer=(public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(&text)
            .unwrap()
            .remove(0);
        let definition = entry.definition.unwrap();
        let context = read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            None,
            &definition,
            Some(sources.binding()),
        )
        .await
        .unwrap();
        let draft = EditorProxySaveDraft::NamedTunnel {
            original_name: None,
            draft: super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: context.sources.binding,
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition,
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: context.sources.tunnel_sources[0].path.clone(),
                    section: "WireGuard".into(),
                    name: "mock-tunnel".into(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: "1280".into(),
                        value: Some("1300".into()),
                    }],
                    declarations: vec![],
                    blocks: vec![],
                }],
                acknowledge_shared_references: false,
            },
        };
        let plan = sources
            .plan_proxy_keystore_edit(
                draft,
                &keystore_test_draft(sources.binding(), &root, &text),
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            plan.sections,
            vec![crate::profile::LinkedProfileSection {
                name: "WireGuard".into(),
                arg: Some("mock-tunnel".into())
            }]
        );
        assert!(
            plan.documents
                .iter()
                .any(|document| document.source.contains("mtu=1300")
                    && document.source.contains("DraftKey = "))
        );
        verify_editor_proxy_keystore_edit(
            &plan,
            super::super::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        let child = fixture.0.join("Managed.conf");
        let child_text = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\nManaged = ssh,ssh.example.test,22,username=mock-user\n";
        fs::write(&child, child_text).unwrap();
        let local_text = "[Proxy]\n#!include Managed.conf\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, local_text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(child_text)
            .unwrap()
            .remove(0);
        let draft = EditorProxySaveDraft::Proxy {
            proxy_path: child.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: entry.definition.unwrap(),
            },
        };
        assert!(
            sources
                .plan_proxy_keystore_edit(
                    draft,
                    &keystore_test_draft(sources.binding(), &root, local_text),
                    true
                )
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&child).unwrap(), child_text);
    }

    #[tokio::test]
    async fn editor_combined_save_can_replace_only_node_reference_and_rejects_unrelated_selection()
    {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let text = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Old\n[Keystore]\nOld = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let mut definition = entry.definition.unwrap();
        definition
            .parameters
            .iter_mut()
            .find(|(key, _)| key == "private-key")
            .unwrap()
            .1 = "DraftKey".into();
        let request = || EditorProxySaveDraft::Proxy {
            proxy_path: root.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                definition: definition.clone(),
            },
        };
        let old = crate::profile::keystore_profile_entries(text)
            .unwrap()
            .remove(0);
        let mut draft = keystore_test_draft(sources.binding(), &root, text);
        draft.sources[0].mutations.insert(
            0,
            crate::profile::KeystoreProfileMutation::Delete {
                line: old.line,
                expected_raw_line: old.raw_line,
            },
        );
        let plan = sources
            .plan_proxy_keystore_edit(request(), &draft, false)
            .await
            .unwrap();
        assert!(plan.shared_references.is_empty());
        assert!(
            plan.documents
                .iter()
                .any(|document| document.source.contains("private-key=DraftKey")
                    || document.source.contains("private-key = DraftKey"))
        );
        assert!(!plan.documents[0].source.contains("Old = "));
        verify_editor_proxy_keystore_edit(
            &plan,
            super::super::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        let unrelated = fixture.0.join("Unrelated.conf");
        fs::write(&unrelated, text).unwrap();
        let unrelated_request = EditorProxySaveDraft::Proxy {
            proxy_path: unrelated,
            mutation: ProxyDraftMutation::Add {
                name: "New".into(),
                definition: definition.clone(),
            },
        };
        assert!(
            sources
                .plan_proxy_keystore_edit(unrelated_request, &draft, true)
                .await
                .is_err()
        );
        #[cfg(unix)]
        {
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            let mut node = request();
            if let EditorProxySaveDraft::Proxy { proxy_path, .. } = &mut node {
                *proxy_path = alias;
            }
            assert!(
                sources
                    .plan_proxy_keystore_edit(node, &draft, true)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn editor_combined_save_rejects_module_also_exposed_by_include() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let module = fixture.0.join("Mock.sgmodule");
        let cache = fixture.0.join("cache");
        let text = "[General]\nloglevel = notify\n";
        fs::write(&module, text).unwrap();
        let root_text = "[Proxy]\n#!include Mock.sgmodule\n[Module]\nMock = Mock.sgmodule\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, root_text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries("[Proxy]\nLocal = direct\n")
            .unwrap()
            .remove(0);
        let draft = keystore_test_draft(sources.binding(), &root, root_text);
        let error = sources
            .plan_proxy_keystore_edit(
                EditorProxySaveDraft::Proxy {
                    proxy_path: module.clone(),
                    mutation: ProxyDraftMutation::Add {
                        name: "Local".into(),
                        definition: entry.definition.unwrap(),
                    },
                },
                &draft,
                true,
            )
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("module source is read-only"));
        assert_eq!(fs::read_to_string(&module).unwrap(), text);
        assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
    }

    fn keystore_test_draft(binding: &str, path: &Path, original: &str) -> EditorKeystoreDraft {
        EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: binding.into(),
            sources: vec![EditorKeystoreDraftSource {
                path: path.to_path_buf(),
                original: original.into(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                    name: "DraftKey".into(),
                    definition: crate::profile::parse_keystore_definition(
                        "type=openssh-private-key,base64=bW9jay1rZXk=",
                    )
                    .unwrap(),
                }],
            }],
        }
    }

    #[tokio::test]
    async fn editor_keystore_draft_preserves_bound_remote_modules_and_physical_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let keys = fixture.0.join("Keys.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        let url = "https://profiles.example.test/nodes";
        let root_text = format!(
            "[Keystore]\n#!include Keys.conf\n[Proxy]\n#!include {url}\n[Rule]\nFINAL,DIRECT\n"
        );
        let key_text = "# keep annotation\r\n[Keystore]\r\nSavedKey = type=openssh-private-key,base64=bW9jay1vbGQ=\r\n[Host]\r\nmock.example.test = 127.0.0.1\r\n";
        fs::write(&root, &root_text).unwrap();
        fs::write(&keys, key_text).unwrap();
        let remote = fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
        let remote_text = fs::read(&remote).unwrap();
        crate::runtime::modules::ModuleCatalog::at(&modules)
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = verbose\n",
            )
            .unwrap();
        let sources = EditorTestSources::load(&root, &cache, Some(&modules), None)
            .await
            .unwrap();
        let original_profile = serde_json::to_value(sources.profile()).unwrap();
        let draft = keystore_test_draft(sources.binding(), &keys, key_text);
        let candidate = sources.keystore_draft_namespace(&draft).await.unwrap();
        let documents = sources.keystore_draft_documents(&draft).await.unwrap();
        let changed: Vec<_> = documents
            .iter()
            .filter(|document| document.original != document.source)
            .collect();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].path, keys.canonicalize().unwrap());
        assert_eq!(changed[0].original, key_text);
        assert!(changed[0].source.contains("DraftKey = "));
        assert!(changed[0].source.contains("# keep annotation\r\n"));
        assert!(documents.iter().any(|document| {
            document.path == root.canonicalize().unwrap()
                && document.original == root_text
                && document.source == root_text
        }));
        // Compare every non-Keystore section exactly, including merged modules.
        let candidate_sections: Vec<_> = candidate
            .profile
            .sections
            .iter()
            .filter(|section| section.name != "Keystore")
            .collect();
        let original_sections: Vec<_> = sources
            .profile()
            .sections
            .iter()
            .filter(|section| section.name != "Keystore")
            .collect();
        assert_eq!(
            serde_json::to_value(candidate_sections).unwrap(),
            serde_json::to_value(original_sections).unwrap()
        );
        let draft_keys = candidate.profile.sections_named("Keystore").flat_map(|section| &section.entries)
            .filter(|entry| matches!(entry, crate::profile::Entry::Named {name, ..} if name == "DraftKey")).count();
        assert_eq!(draft_keys, 1);
        assert_eq!(
            serde_json::to_value(sources.profile()).unwrap(),
            original_profile
        );
        assert!(candidate.remote_documents == sources.loaded.remote_documents);
        assert_eq!(fs::read_to_string(&keys).unwrap(), key_text);
        assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
        assert_eq!(fs::read(&remote).unwrap(), remote_text);
        sources.verify().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_keystore_documents_support_guarded_publication_and_restore() {
        use super::super::profile_source_edit::{
            ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource,
            verify_profile_source_edit,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let keys = fixture.0.join("Keys.conf");
        let original =
            "# keep\r\n[Keystore]\r\nSaved = type=openssh-private-key,base64=bW9jaw==\r\n";
        fs::write(
            &root,
            "[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        fs::write(&keys, original).unwrap();
        let sources = EditorTestSources::load(&root, &fixture.0.join("cache"), None, None)
            .await
            .unwrap();
        let documents = sources
            .keystore_draft_documents(&keystore_test_draft(sources.binding(), &keys, original))
            .await
            .unwrap();
        let fingerprints: Vec<_> = documents
            .iter()
            .map(|document| {
                super::super::profile_file_management::fingerprint(
                    &document.path,
                    Some(document.original.as_bytes()),
                )
                .unwrap()
            })
            .collect();
        let targets: Vec<_> = documents
            .iter()
            .map(|document| ProfileSourceTarget {
                path: document.path.clone(),
                target: document.path.clone(),
            })
            .collect();
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original,
        )
        .unwrap();
        let changed = documents
            .iter()
            .find(|document| document.original != document.source)
            .unwrap();
        let temporary = fixture.0.join("publication.tmp");
        fs::write(&temporary, &changed.source).unwrap();
        fs::rename(&temporary, &changed.path).unwrap();
        let published = [PublishedProfileSource {
            path: changed.path.clone(),
            identity: super::super::profile_file_management::fingerprint(&changed.path, None)
                .unwrap()
                .identity
                .unwrap(),
        }];
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Published(&published),
        )
        .unwrap();
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Original
            )
            .is_err()
        );
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Restored(&published)
            )
            .is_err()
        );
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Published(&[])
            )
            .is_err()
        );
        let extra = [PublishedProfileSource {
            path: root.canonicalize().unwrap(),
            identity: fingerprints
                .iter()
                .find(|file| file.path == root.canonicalize().unwrap())
                .unwrap()
                .identity
                .unwrap(),
        }];
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Published(&extra)
            )
            .is_err()
        );
        // Keep the published inode alive so restoration must receive a new one.
        fs::rename(&changed.path, fixture.0.join("published.tmp")).unwrap();
        fs::write(&temporary, &changed.original).unwrap();
        fs::rename(&temporary, &changed.path).unwrap();
        let restored = [PublishedProfileSource {
            path: changed.path.clone(),
            identity: super::super::profile_file_management::fingerprint(&changed.path, None)
                .unwrap()
                .identity
                .unwrap(),
        }];
        assert_ne!(restored[0].identity, published[0].identity);
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Restored(&restored),
        )
        .unwrap();
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Restored(&published)
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&keys).unwrap(), original);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_keystore_guard_rejects_dependency_replacement_and_logical_retargeting() {
        use super::super::profile_source_edit::{
            ProfileSourceEditPhase, ProfileSourceTarget, verify_profile_source_edit,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let keys = fixture.0.join("Keys.conf");
        let alias = fixture.0.join("KeysAlias.conf");
        let original = "[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n";
        fs::write(
            &root,
            "[Keystore]\n#!include KeysAlias.conf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        fs::write(&keys, original).unwrap();
        std::os::unix::fs::symlink(&keys, &alias).unwrap();
        let sources = EditorTestSources::load(&root, &fixture.0.join("cache"), None, None)
            .await
            .unwrap();
        let documents = sources
            .keystore_draft_documents(&keystore_test_draft(sources.binding(), &keys, original))
            .await
            .unwrap();
        let mut fingerprints: Vec<_> = documents
            .iter()
            .map(|document| {
                super::super::profile_file_management::fingerprint(
                    &document.path,
                    Some(document.original.as_bytes()),
                )
                .unwrap()
            })
            .collect();
        fingerprints.push(
            super::super::profile_file_management::fingerprint(&alias, Some(original.as_bytes()))
                .unwrap(),
        );
        let targets: Vec<_> = fingerprints
            .iter()
            .map(|file| ProfileSourceTarget {
                path: file.path.clone(),
                target: file.path.canonicalize().unwrap(),
            })
            .collect();
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original,
        )
        .unwrap();
        let other = fixture.0.join("Other.conf");
        fs::write(&other, original).unwrap();
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Original
            )
            .is_err()
        );
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&keys, &alias).unwrap();
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original,
        )
        .unwrap();
        let root_text = fs::read(&root).unwrap();
        fs::rename(&root, fixture.0.join("root-original.tmp")).unwrap();
        fs::write(&root, root_text).unwrap();
        assert!(
            verify_profile_source_edit(
                &documents,
                &fingerprints,
                &targets,
                ProfileSourceEditPhase::Original
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn editor_keystore_candidate_retains_composed_physical_documents() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let original = "# keep\r\n[Proxy]\r\nSaved = reject\r\n[Keystore]\r\nSavedKey = type=openssh-private-key,base64=bW9jay1vbGQ=\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        fs::write(&root, original).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::keystore_profile_entries(original)
            .unwrap()
            .remove(0);
        let mutation = crate::profile::KeystoreProfileMutation::Update {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            definition: crate::profile::parse_keystore_definition(
                "type=openssh-private-key,base64=bW9jay1uZXc=",
            )
            .unwrap(),
        };
        let mut draft = keystore_test_draft(sources.binding(), &root, original);
        draft.sources[0].mutations.insert(0, mutation.clone());
        let dependency = crate::profile::PolicyFileEdit {
            path: root.clone(),
            original: original.into(),
            source: original.replace("[Keystore]", "Added = direct\r\n[Keystore]"),
        };
        let candidate = sources
            .keystore_draft_candidate(&draft, std::slice::from_ref(&dependency))
            .await
            .unwrap();
        assert_eq!(candidate.documents.len(), 1);
        let document = &candidate.documents[0];
        assert_eq!(document.path, root.canonicalize().unwrap());
        assert_eq!(document.original, original);
        let mut expected = original.to_owned();
        for mutation in &draft.sources[0].mutations {
            expected = crate::profile::edit_keystore_profile_entry(&expected, mutation).unwrap();
        }
        expected = expected.replace("[Keystore]", "Added = direct\r\n[Keystore]");
        assert_eq!(document.source, expected);
        let parsed = crate::profile::parse_file_with_bound_sources(
            &document.path,
            &ParseOptions::default(),
            std::collections::HashMap::from([(document.path.clone(), document.source.clone())]),
            std::collections::HashMap::new(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&parsed.sections).unwrap(),
            serde_json::to_value(&candidate.namespace.profile.sections).unwrap()
        );
        // A repeated physical edit must not silently discard either candidate.
        assert!(
            sources
                .keystore_draft_candidate(&draft, &[dependency.clone(), dependency])
                .await
                .is_err()
        );
        let conflicting = crate::profile::PolicyFileEdit {
            path: root.clone(),
            original: original.into(),
            source: crate::profile::edit_keystore_profile_entry(original, &mutation).unwrap(),
        };
        assert!(
            sources
                .keystore_draft_candidate(&draft, &[conflicting])
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), original);
        sources.verify().await.unwrap();
    }

    #[tokio::test]
    async fn editor_keystore_draft_rejects_stale_unrelated_repeated_and_oversized_inputs() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let foreign = fixture.0.join("Foreign.conf");
        let cache = fixture.0.join("cache");
        let text = "[Keystore]\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        fs::write(&foreign, text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let mut draft = keystore_test_draft(sources.binding(), &foreign, text);
        let error = sources
            .keystore_draft_namespace(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            !error.contains("Foreign") && !error.contains("DraftKey") && !error.contains("bW9j")
        );
        draft.sources[0].path = root.clone();
        draft.sources[0].original = "[Keystore]\n# changed\n".into();
        assert!(sources.keystore_draft_namespace(&draft).await.is_err());
        draft.sources[0].original = text.into();
        draft.expected_binding = "stale".into();
        assert!(sources.keystore_draft_namespace(&draft).await.is_err());
        draft.expected_binding = sources.binding().into();
        draft.sources.push(
            keystore_test_draft(sources.binding(), &root, text)
                .sources
                .remove(0),
        );
        assert!(sources.keystore_draft_namespace(&draft).await.is_err());
        draft.sources.pop();
        draft.sources[0].original = "x".repeat(4 * 1024 * 1024);
        assert!(sources.keystore_draft_namespace(&draft).await.is_err());
        draft.sources[0].original = text.into();
        fs::write(&root, format!("{text}# changed\n")).unwrap();
        assert!(sources.keystore_draft_namespace(&draft).await.is_err());
        assert_eq!(fs::read_to_string(&foreign).unwrap(), text);
    }

    #[tokio::test]
    async fn editor_keystore_draft_rejects_managed_cache_module_and_symlink_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let keys = fixture.0.join("Keys.conf");
        let parent = fixture.0.join("Parent.conf");
        let cache = fixture.0.join("cache");
        let text = "[Keystore]\nSavedKey = type=openssh-private-key,base64=bW9jaw==\n";
        fs::write(&keys, text).unwrap();
        fs::write(&parent, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Keystore]\n#!include Keys.conf\n").unwrap();
        fs::write(&root, "[Keystore]\n#!include Parent.conf\n").unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        assert!(
            sources
                .keystore_draft_profile(&keystore_test_draft(sources.binding(), &keys, text))
                .await
                .is_err()
        );
        fs::create_dir_all(&cache).unwrap();
        let owned = cache.join("Owned.conf");
        fs::write(&owned, text).unwrap();
        fs::write(&root, "[Keystore]\n#!include cache/Owned.conf\n").unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        assert!(
            sources
                .keystore_draft_profile(&keystore_test_draft(sources.binding(), &owned, text))
                .await
                .is_err()
        );
        let modules = fixture.0.join("modules");
        let module = modules.join("Mock.sgmodule");
        let module_text = "#!name=Mock\n[General]\nloglevel = verbose\n";
        crate::runtime::modules::ModuleCatalog::at(&modules)
            .install(
                "Mock",
                "https://modules.example.test/mock",
                module_text.as_bytes(),
            )
            .unwrap();
        fs::write(&root, "[Keystore]\n#!include Keys.conf\n").unwrap();
        let sources = EditorTestSources::load(&root, &cache, Some(&modules), None)
            .await
            .unwrap();
        assert!(
            sources
                .keystore_draft_profile(&keystore_test_draft(
                    sources.binding(),
                    &module,
                    module_text
                ))
                .await
                .is_err()
        );
        #[cfg(unix)]
        {
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&keys, &alias).unwrap();
            fs::write(&root, "[Keystore]\n#!include Keys.conf\n").unwrap();
            let sources = EditorTestSources::load(&root, &cache, None, None)
                .await
                .unwrap();
            assert!(
                sources
                    .keystore_draft_profile(&keystore_test_draft(sources.binding(), &alias, text))
                    .await
                    .is_err()
            );
        }
        assert_eq!(fs::read_to_string(&keys).unwrap(), text);
        assert_eq!(fs::read_to_string(&owned).unwrap(), text);
        assert_eq!(fs::read_to_string(&module).unwrap(), module_text);
    }

    #[tokio::test]
    async fn editor_test_sources_freeze_namespace_and_reject_dependency_changes() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Root.conf");
        let local = fixture.0.join("Local.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        let url = "https://profiles.example.test/nodes?token=mock-secret";
        fs::write(
            &path,
            format!("[Proxy]\n#!include Local.conf\n#!include {url}\n[Rule]\nFINAL,Local\n"),
        )
        .unwrap();
        fs::write(&local, "[Proxy]\nLocal = direct\n").unwrap();
        let remote = fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
        fs::write(cache.join("remote-cache.lock"), "").unwrap();
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = verbose\n",
            )
            .unwrap();
        let sources = EditorTestSources::load(&path, &cache, Some(&modules), None)
            .await
            .unwrap();
        let frozen = serde_json::to_value(sources.profile()).unwrap();
        sources.verify().await.unwrap();
        // An idle source snapshot must not retain the cache reader's lock.
        let lock = fs::File::options()
            .read(true)
            .write(true)
            .open(cache.join("remote-cache.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        lock.unlock().unwrap();
        fs::write(&local, "[Proxy]\nLocal = reject\n").unwrap();
        assert!(sources.verify().await.is_err());
        assert_eq!(serde_json::to_value(sources.profile()).unwrap(), frozen);
        fs::write(&local, "[Proxy]\nLocal = direct\n").unwrap();
        sources.verify().await.unwrap();
        fs::write(&remote, "[Proxy]\nRemote = direct\n").unwrap();
        assert!(sources.verify().await.is_err());
        fs::write(&remote, "[Proxy]\nRemote = reject\n").unwrap();
        sources.verify().await.unwrap();
        catalog.set_enabled("Mock", false).unwrap();
        assert!(sources.verify().await.is_err());
        assert!(
            EditorTestSources::load(&path, &cache, Some(&modules), Some(sources.binding()))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn editor_test_sources_reject_new_generation_even_with_identical_content() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        for generation in [1, 2] {
            let name = format!("g-{generation:032x}");
            let directory = cache.join("remote-generations").join(&name);
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("generation.lock"), "").unwrap();
        }
        let publish = |generation: u32| {
            fs::write(
                cache.join("remote-cache.json"),
                format!(r#"{{"schema_version":1,"generation":"g-{generation:032x}"}}"#),
            )
            .unwrap();
        };
        publish(1);
        let sources = EditorTestSources::load(&path, &cache, None, None)
            .await
            .unwrap();
        publish(2);
        assert!(sources.verify().await.is_err());
        let current = EditorTestSources::load(&path, &cache, None, None)
            .await
            .unwrap();
        assert_ne!(sources.binding(), current.binding());
        assert_eq!(
            serde_json::to_value(sources.profile()).unwrap(),
            serde_json::to_value(current.profile()).unwrap()
        );
    }

    #[tokio::test]
    async fn editor_test_sources_missing_cache_never_fetches_or_exposes_url() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/nodes?token=mock-secret",
            listener.local_addr().unwrap()
        );
        fs::write(&path, format!("[Proxy]\n#!include {url}\n")).unwrap();
        let error = EditorTestSources::load(&path, &cache, None, None)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("http://"));
        assert!(!cache.exists());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    fn rename_request(path: &Path, source_path: &Path) -> CachedEntryRenameRequest {
        CachedEntryRenameRequest {
            path: path.into(),
            source_path: source_path.into(),
            line: 2,
            expected_raw_line: "Old = direct # keep\r\n".into(),
            name: "New".into(),
            keystore: false,
            expected_binding: None,
        }
    }

    fn delete_request(path: &Path, source_path: &Path) -> CachedEntryDeleteRequest {
        CachedEntryDeleteRequest {
            path: path.into(),
            source_path: source_path.into(),
            line: 2,
            expected_raw_line: "Old = direct # keep\r\n".into(),
            expected_binding: None,
        }
    }

    fn apply_cached_rename(plan: &CachedProfileRenamePlan) -> BTreeMap<PathBuf, Option<[u64; 2]>> {
        for (index, document) in plan.plan.documents.iter().enumerate() {
            if document.original != document.source {
                let temporary = document
                    .fingerprint
                    .path
                    .with_extension(format!("rename-{index}"));
                fs::write(&temporary, &document.source).unwrap();
                fs::rename(temporary, &document.fingerprint.path).unwrap();
            }
        }
        fs::rename(&plan.plan.path, &plan.plan.destination).unwrap();
        plan.plan
            .documents
            .iter()
            .map(|document| {
                let path = rename_path(&document.fingerprint.path, &plan.plan);
                let identity = super::super::profile_file_management::fingerprint(&path, None)
                    .unwrap()
                    .identity;
                (path, identity)
            })
            .collect()
    }

    #[tokio::test]
    async fn cached_rename_result_checks_native_move_sources_and_remote_dependencies() {
        let fixture = Fixture::new();
        let directory = fixture.0.join("profiles");
        fs::create_dir(&directory).unwrap();
        let selected = directory.join("Old.conf");
        let root = directory.join("Root.conf");
        let startup = fixture.0.join("Startup.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/rules?token=mock-secret";
        fs::write(&selected, "[Rule]\nFINAL,DIRECT\n").unwrap();
        fs::write(&root, format!("[Script]\nLocal = type=generic,script-path=Old.conf\n[Ruleset Remote]\n#!include {url}\n[Rule]\nRULE-SET,Remote,DIRECT\n")).unwrap();
        fs::write(
            &startup,
            format!(
                "[Script]\nAudit = type=generic,script-path={}\n",
                selected.canonicalize().unwrap().display()
            ),
        )
        .unwrap();
        let remote = fixture.cache(&cache, url, "[Ruleset Remote]\nDOMAIN,example.test\n");
        let request = CachedProfileRenameRequest {
            directory: directory.clone(),
            path: selected,
            name: "New".into(),
            protected_paths: vec![startup],
            expected_bindings: None,
        };
        let plan = plan_cached_profile_rename(&cache, None, &request)
            .await
            .unwrap();
        let identities = apply_cached_rename(&plan);
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .unwrap();
        // Guard validation is repeatable for the final publication fence.
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .unwrap();
        let extra = directory.join("Extra.conf");
        fs::write(&extra, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, None, &plan, &identities)
                .await
                .is_err()
        );
        fs::remove_file(extra).unwrap();
        let original = fs::read(&root).unwrap();
        fs::write(&root, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, None, &plan, &identities)
                .await
                .is_err()
        );
        fs::write(&root, original).unwrap();
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .unwrap();
        fs::write(remote, "[Ruleset Remote]\nDOMAIN,changed.example.test\n").unwrap();
        let error = validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains(url));
        assert!(!error.contains("mock-secret"));
        assert!(error.contains("cached dependencies changed"));
    }

    #[tokio::test]
    async fn cached_rename_result_rejects_identity_swaps_and_incomplete_transaction_records() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Old.conf");
        let cache = fixture.0.join("cache");
        fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let request = CachedProfileRenameRequest {
            directory: fixture.0.clone(),
            path,
            name: "New".into(),
            protected_paths: vec![],
            expected_bindings: None,
        };
        let plan = plan_cached_profile_rename(&cache, None, &request)
            .await
            .unwrap();
        let identities = apply_cached_rename(&plan);
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, None, &plan, &BTreeMap::new())
                .await
                .is_err()
        );
        let replacement = fixture.0.join("replacement.tmp");
        fs::copy(&plan.plan.destination, &replacement).unwrap();
        fs::rename(&replacement, &plan.plan.destination).unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, None, &plan, &identities)
                .await
                .is_err()
        );
        // Even a caller accepting the new identity cannot replace an unchanged
        // selected document: it must be the inode that was actually moved.
        let swapped = BTreeMap::from([(
            plan.plan.destination.clone(),
            super::super::profile_file_management::fingerprint(&plan.plan.destination, None)
                .unwrap()
                .identity,
        )]);
        assert!(
            validate_cached_profile_rename_result(&cache, None, &plan, &swapped)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_rename_result_binds_module_catalog_and_cache_generation() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Old.conf");
        let root = fixture.0.join("Root.conf");
        let modules = fixture.0.join("modules");
        let cache = fixture.0.join("cache");
        fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        fs::write(
            &root,
            "[Module]\nInstall = https://modules.example.test/install,asset=Old.conf\n",
        )
        .unwrap();
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog.install("Install", "https://modules.example.test/install",
            b"#!name=Install\n#!arguments=asset=Unused.js\n[Script]\nLocal = type=generic,script-path=%asset%\n").unwrap();
        let request = CachedProfileRenameRequest {
            directory: fixture.0.clone(),
            path,
            name: "New".into(),
            protected_paths: vec![],
            expected_bindings: None,
        };
        let plan = plan_cached_profile_rename(&cache, Some(&modules), &request)
            .await
            .unwrap();
        let identities = apply_cached_rename(&plan);
        validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
            .await
            .unwrap();
        let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
        fs::create_dir_all(&generation).unwrap();
        fs::write(generation.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
        )
        .unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
                .await
                .is_err()
        );
        fs::remove_file(cache.join("remote-cache.json")).unwrap();
        validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
            .await
            .unwrap();
        catalog.set_enabled("Install", false).unwrap();
        assert!(
            validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_file_rename_binds_all_roots_and_external_startup_without_fetching_or_writing() {
        let fixture = Fixture::new();
        let directory = fixture.0.join("profiles");
        fs::create_dir(&directory).unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/readonly", server.local_addr().unwrap());
        let selected = directory.join("Old.conf");
        let root = directory.join("Root.conf");
        let startup = fixture.0.join("Startup.conf");
        let cache = fixture.0.join("cache");
        let source = format!(
            "[Script]\r\nLocal = type=generic,script-path=Old.conf\r\n[Ruleset RemoteNamed]\r\n#!include {url}\r\n[Rule]\r\nRULE-SET,RemoteNamed,DIRECT\r\n"
        );
        fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
        fs::write(&root, &source).unwrap();
        let startup_source = format!(
            "[Script]\nAudit = type=generic,script-path={}\n",
            selected.canonicalize().unwrap().display()
        );
        fs::write(&startup, &startup_source).unwrap();
        let remote = fixture.cache(&cache, &url, "[Ruleset RemoteNamed]\nDOMAIN,example.test\n");
        let request = CachedProfileRenameRequest {
            directory: directory.clone(),
            path: selected.clone(),
            name: "New".into(),
            protected_paths: vec![startup.clone()],
            expected_bindings: None,
        };
        let plan = plan_cached_profile_rename(&cache, None, &request)
            .await
            .unwrap();
        assert_eq!(plan.namespace_bindings.len(), 3);
        assert!(
            plan.plan
                .affected_profiles
                .contains(&startup.canonicalize().unwrap())
        );
        assert!(
            plan.plan
                .documents
                .iter()
                .any(|document| document.source.contains("script-path=New.conf\r\n"))
        );
        validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
            .await
            .unwrap();
        let extra = directory.join("Extra.conf");
        fs::write(&extra, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(
            validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
                .await
                .is_err()
        );
        fs::remove_file(&extra).unwrap();
        fs::write(
            &remote,
            "[Ruleset RemoteNamed]\nDOMAIN,changed.example.test\n",
        )
        .unwrap();
        assert!(
            validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
                .await
                .is_err()
        );
        fs::remove_file(&remote).unwrap();
        assert!(
            plan_cached_profile_rename(&cache, None, &request)
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert_eq!(fs::read_to_string(&startup).unwrap(), startup_source);
        assert!(!directory.join("New.conf").exists());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_file_rename_preserves_catalog_arguments_and_readonly_modules() {
        let fixture = Fixture::new();
        let selected = fixture.0.join("Old.conf");
        let root = fixture.0.join("Root.conf");
        let modules = fixture.0.join("modules");
        let cache = fixture.0.join("cache");
        fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
        fs::write(
            &root,
            "[Module]\nInstall = https://modules.example.test/install,asset=Old.conf\n",
        )
        .unwrap();
        fs::write(fixture.0.join("Unused.js"), "$done(true);\n").unwrap();
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        let module_source = b"#!name=Install\n#!arguments=asset=Unused.js&level=info\n[Script]\nAmbient = type=generic,script-path=%asset%\n[General]\nloglevel = %level%\n";
        catalog
            .install(
                "Install",
                "https://modules.example.test/install",
                module_source,
            )
            .unwrap();
        catalog
            .set_arguments(
                "Install",
                BTreeMap::from([
                    ("level".into(), "verbose".into()),
                    ("asset".into(), "Unused.js".into()),
                ]),
            )
            .unwrap();
        let request = CachedProfileRenameRequest {
            directory: fixture.0.clone(),
            path: selected.clone(),
            name: "New".into(),
            protected_paths: vec![],
            expected_bindings: None,
        };
        let plan = plan_cached_profile_rename(&cache, Some(&modules), &request)
            .await
            .unwrap();
        assert!(
            plan.plan
                .documents
                .iter()
                .any(|document| document.source.contains("asset=New.conf"))
        );
        let module = modules.join("Install.sgmodule").canonicalize().unwrap();
        let document = plan
            .plan
            .documents
            .iter()
            .find(|document| document.fingerprint.path == module)
            .unwrap();
        assert_eq!(document.original, document.source);
        validate_cached_profile_rename_plan(&cache, Some(&modules), &plan, &[])
            .await
            .unwrap();
        catalog.set_enabled("Install", false).unwrap();
        assert!(
            validate_cached_profile_rename_plan(&cache, Some(&modules), &plan, &[])
                .await
                .is_err()
        );
        assert_eq!(fs::read(&module).unwrap(), module_source);
        assert!(!fixture.0.join("New.conf").exists());
    }

    #[tokio::test]
    async fn cached_file_rename_rejects_readonly_remote_references_and_generation_changes() {
        let fixture = Fixture::new();
        let selected = fixture.0.join("Old.conf");
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/readonly?token=mock-secret";
        fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
        let source = format!("[Script]\n#!include {url}\n");
        fs::write(&root, &source).unwrap();
        fixture.cache(
            &cache,
            url,
            "[Script]\nRemote = type=generic,script-path=Old.conf\n",
        );
        let request = CachedProfileRenameRequest {
            directory: fixture.0.clone(),
            path: selected.clone(),
            name: "New".into(),
            protected_paths: vec![],
            expected_bindings: None,
        };
        let error = plan_cached_profile_rename(&cache, None, &request)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Rename is unavailable"));
        assert!(!error.contains(url));
        assert!(!error.contains("mock-secret"));
        fixture.cache(
            &cache,
            url,
            "[Script]\nRemote = type=generic,script-path=Unused.js\n",
        );
        let plan = plan_cached_profile_rename(&cache, None, &request)
            .await
            .unwrap();
        let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
        fixture.cache(
            &generation,
            url,
            "[Script]\nRemote = type=generic,script-path=Unused.js\n",
        );
        fs::write(generation.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
        )
        .unwrap();
        assert!(
            validate_cached_profile_rename_plan(&cache, None, &plan, &[])
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert!(!fixture.0.join("New.conf").exists());
    }

    #[tokio::test]
    async fn cached_delete_binds_complete_namespace_and_never_fetches_or_writes() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/readonly", server.local_addr().unwrap());
        let root = fixture.0.join("Example.conf");
        let nodes = fixture.0.join("Nodes.conf");
        let cache = fixture.0.join("cache");
        let source = format!(
            "[Proxy]\r\n#!include Nodes.conf\r\n#!include {url}\r\n[Ponte]\r\nclient-proxy-name = Old\r\nserver-proxy-name = DIRECT,Old\r\n#!include {url}\r\n[Proxy Group]\r\n#!include {url}\r\n"
        );
        let node_source = "[Proxy]\r\nOld = direct # keep\r\n";
        fs::write(&root, &source).unwrap();
        fs::write(&nodes, node_source).unwrap();
        let remote = fixture.cache(&cache, &url, "[Proxy]\nRemote = reject\n");
        let mut request = delete_request(&root, &nodes);
        let plan = plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .unwrap();
        assert_eq!(plan["declarations_changed"], 1);
        assert_eq!(plan["references_changed"], 2);
        assert_eq!(plan["external_references"], true);
        assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
        request.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
        plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .unwrap();
        fixture.cache(&cache, &url, "[Proxy]\nRemote = direct\n");
        assert!(
            plan_cached_file_policy_delete(&cache, None, &request)
                .await
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
        request.expected_binding = None;
        for body in [
            "[Ponte]\nclient-proxy-name = Old\n",
            "[Ponte]\nserver-proxy-name = DIRECT,Old\n",
            "[Proxy Group]\nRemote = select,Old\n",
        ] {
            fixture.cache(&cache, &url, body);
            let error = plan_cached_file_policy_delete(&cache, None, &request)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("Delete is unavailable"));
            assert!(!error.contains(&url));
            assert_eq!(fs::read_to_string(&remote).unwrap(), body);
        }
        fixture.cache(&cache, &url, "[Proxy]\nOld = reject #!IOS-ONLY\n");
        fs::write(&nodes, "[Proxy]\r\nOld = direct #!MACOS-ONLY\r\n").unwrap();
        request.expected_raw_line = "Old = direct #!MACOS-ONLY\r\n".into();
        let plan = plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .unwrap();
        assert_eq!(plan["references_changed"], 0);
        fs::write(&nodes, node_source).unwrap();
        request.expected_raw_line = "Old = direct # keep\r\n".into();
        fixture.cache(&cache, &url, "[Proxy]\nRemote = reject\n");
        let module = fixture.0.join("Mock.sgmodule");
        fs::write(&module, "#!name=Mock\n[Ponte]\nclient-proxy-name = Old\n").unwrap();
        fs::write(&root, format!("{source}[Module]\r\nMock.sgmodule\r\n")).unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &request)
                .await
                .is_err()
        );
        fs::write(&root, &source).unwrap();
        fs::remove_file(&remote).unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &request)
                .await
                .is_err()
        );
        assert!(!remote.exists());
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_delete_refuses_managed_unrelated_module_cache_and_symlink_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let nodes = fixture.0.join("Nodes.conf");
        let parent = fixture.0.join("Parent.conf");
        let cache = fixture.0.join("cache");
        let source = "[Proxy]\r\nOld = direct # keep\r\n";
        fs::write(&nodes, source).unwrap();
        fs::write(&root, "[Proxy]\n#!include Parent.conf\n").unwrap();
        fs::write(&parent, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Nodes.conf\n").unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &nodes))
                .await
                .is_err()
        );
        fs::write(&root, "[Proxy]\n#!include Nodes.conf\n").unwrap();
        let unrelated = fixture.0.join("Unrelated.conf");
        fs::write(&unrelated, source).unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &unrelated))
                .await
                .is_err()
        );
        #[cfg(unix)]
        {
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&nodes, &alias).unwrap();
            assert!(
                plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &alias))
                    .await
                    .is_err()
            );
        }
        fs::create_dir_all(&cache).unwrap();
        let owned = cache.join("Owned.conf");
        fs::write(&owned, source).unwrap();
        fs::write(&root, "[Proxy]\n#!include cache/Owned.conf\n").unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &owned))
                .await
                .is_err()
        );
        let module = fixture.0.join("Mock.sgmodule");
        fs::write(&module, source).unwrap();
        fs::write(&root, "[Module]\nMock.sgmodule\n").unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &module))
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&nodes).unwrap(), source);
        assert_eq!(fs::read_to_string(&owned).unwrap(), source);
        assert_eq!(fs::read_to_string(&module).unwrap(), source);
    }

    #[tokio::test]
    async fn cached_rename_plans_bound_local_references_without_writes_or_fetches() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/readonly", server.local_addr().unwrap());
        let root = fixture.0.join("Example.conf");
        let nodes = fixture.0.join("Nodes.conf");
        let cache = fixture.0.join("cache");
        let root_source = format!(
            "[Proxy]\r\n#!include Nodes.conf\r\n#!include {url}\r\n[Proxy Group]\r\nGroup = select,Old,Remote\r\n[Rule]\r\nFINAL,Old\r\n"
        );
        let node_source = "[Proxy]\r\nOld = direct # keep\r\n";
        fs::write(&root, &root_source).unwrap();
        fs::write(&nodes, node_source).unwrap();
        let remote_source = "[Proxy]\nRemote = reject\n";
        let remote = fixture.cache(&cache, &url, remote_source);
        let request = rename_request(&root, &nodes);
        let plan = plan_cached_file_entry_rename(&cache, None, &request)
            .await
            .unwrap();
        assert_eq!(plan["declarations_changed"], 1);
        assert_eq!(plan["references_changed"], 2);
        assert_eq!(plan["external_references"], true);
        assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
        let binding = plan["namespace_binding"].as_str().unwrap().to_owned();
        load_cached_sources(&root, &cache, None, Some(&binding))
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
        assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
        fixture.cache(&cache, &url, "[Proxy]\nRemote = direct\n");
        let stale = CachedEntryRenameRequest {
            expected_binding: Some(binding),
            ..request
        };
        assert!(
            plan_cached_file_entry_rename(&cache, None, &stale)
                .await
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
        assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
    }

    #[tokio::test]
    async fn cached_rename_rejects_remote_and_module_conflicts_and_references() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/readonly?token=mock-secret";
        let source = format!(
            "[Proxy]\r\nOld = direct # keep\r\n#!include {url}\r\n[Proxy Group]\r\n#!include {url}\r\n[Ponte]\r\n#!include {url}\r\n"
        );
        fs::write(&root, &source).unwrap();
        let request = rename_request(&root, &root);
        for body in [
            "[Proxy]\nNew = reject\n",
            "[Proxy Group]\nRemote = select,Old\n",
            "[Ponte]\nclient-proxy-name = Old\n",
            "[Ponte]\nserver-proxy-name = DIRECT,Old\n",
        ] {
            fixture.cache(&cache, url, body);
            let error = plan_cached_file_entry_rename(&cache, None, &request)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("Rename is unavailable"));
            assert!(!error.contains(url));
            assert!(!error.contains("mock-secret"));
        }
        fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
        let module = fixture.0.join("Mock.sgmodule");
        fs::write(&root, format!("{source}[Module]\r\nMock.sgmodule\r\n")).unwrap();
        for body in [
            "#!name=Mock\n[Proxy Group]\nModule Group = select,Old\n",
            "#!name=Mock\n[Ponte]\nserver-proxy-name = DIRECT,Old\n",
        ] {
            fs::write(&module, body).unwrap();
            assert!(
                plan_cached_file_entry_rename(&cache, None, &request)
                    .await
                    .is_err()
            );
            assert_eq!(fs::read_to_string(&module).unwrap(), body);
        }
    }

    #[tokio::test]
    async fn cached_rename_rejects_managed_ancestors_unrelated_and_symlink_selections() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let nodes = fixture.0.join("Nodes.conf");
        let parent = fixture.0.join("Parent.conf");
        let cache = fixture.0.join("cache");
        fs::write(&root, "[Proxy]\n#!include Parent.conf\n").unwrap();
        fs::write(&parent, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Nodes.conf\n").unwrap();
        fs::write(&nodes, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &nodes))
                .await
                .is_err()
        );
        let unrelated = fixture.0.join("Unrelated.conf");
        fs::write(&unrelated, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &unrelated))
                .await
                .is_err()
        );
        #[cfg(unix)]
        {
            fs::write(&root, "[Proxy]\n#!include Nodes.conf\n").unwrap();
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&nodes, &alias).unwrap();
            assert!(
                plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &alias))
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            fs::read_to_string(&nodes).unwrap(),
            "[Proxy]\r\nOld = direct # keep\r\n"
        );
        let folder = fixture.0.join("profiles");
        fs::create_dir(&folder).unwrap();
        let confined_root = folder.join("Example.conf");
        fs::write(&confined_root, "[Proxy]\n#!include ../Nodes.conf\n").unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &rename_request(&confined_root, &nodes))
                .await
                .is_err()
        );
        fs::create_dir_all(&cache).unwrap();
        let protected = cache.join("Owned.conf");
        fs::write(&protected, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
        fs::write(&root, "[Proxy]\n#!include cache/Owned.conf\n").unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &protected))
                .await
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(&protected).unwrap(),
            "[Proxy]\r\nOld = direct # keep\r\n"
        );
    }

    #[tokio::test]
    async fn cached_keystore_rename_updates_local_and_rejects_readonly_cert_references() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/readonly";
        let source = format!(
            "[Keystore]\nKey = type=p12, base64=bW9jaw==, password=mock-pass\n[Proxy]\nLocal = https, tls.example.test, 443, client-cert=Key\n#!include {url}\n"
        );
        fs::write(&root, &source).unwrap();
        let request = CachedEntryRenameRequest {
            expected_raw_line: "Key = type=p12, base64=bW9jaw==, password=mock-pass\n".into(),
            keystore: true,
            ..rename_request(&root, &root)
        };
        fixture.cache(&cache, url, "[Proxy]\nRemote = direct\n");
        let plan = plan_cached_file_entry_rename(&cache, None, &request)
            .await
            .unwrap();
        assert_eq!(plan["declarations_changed"], 1);
        assert_eq!(plan["references_changed"], 1);
        fixture.cache(
            &cache,
            url,
            "[Proxy]\nRemote = https, remote.example.test, 443, client-cert=Key\n",
        );
        assert!(
            plan_cached_file_entry_rename(&cache, None, &request)
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
    }

    #[tokio::test]
    async fn cached_entry_edits_bind_installed_modules_and_cache_generation() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let url = "https://profiles.example.test/readonly";
        let source = format!("[Proxy]\r\nOld = direct # keep\r\n#!include {url}\r\n");
        fs::write(&root, &source).unwrap();
        let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
        fixture.cache(&generation, url, "[Proxy]\nRemote = reject\n");
        fs::write(generation.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
        )
        .unwrap();
        let modules = fixture.0.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nloglevel = verbose\n",
            )
            .unwrap();
        let mut request = rename_request(&root, &root);
        let mut deletion = delete_request(&root, &root);
        let plan = plan_cached_file_entry_rename(&cache, Some(&modules), &request)
            .await
            .unwrap();
        assert_eq!(plan["external_references"], true);
        request.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
        let plan = plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
            .await
            .unwrap();
        assert_eq!(plan["external_references"], true);
        deletion.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
        catalog.set_enabled("Mock", false).unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
                .await
                .is_err()
        );
        assert!(
            plan_cached_file_entry_rename(&cache, Some(&modules), &request)
                .await
                .is_err()
        );
        request.expected_binding = None;
        deletion.expected_binding = None;
        let current = plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
            .await
            .unwrap();
        deletion.expected_binding = Some(current["namespace_binding"].as_str().unwrap().into());
        let current = plan_cached_file_entry_rename(&cache, Some(&modules), &request)
            .await
            .unwrap();
        request.expected_binding = Some(current["namespace_binding"].as_str().unwrap().into());
        let successor = cache.join("remote-generations/g-00000000000000000000000000000002");
        fixture.cache(&successor, url, "[Proxy]\nRemote = reject\n");
        fs::write(successor.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000002"}"#,
        )
        .unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
                .await
                .is_err()
        );
        assert!(
            plan_cached_file_entry_rename(&cache, Some(&modules), &request)
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
    }

    #[tokio::test]
    async fn external_local_members_resolve_remote_names_before_same_named_files() {
        use crate::runtime::{
            DomainSetReadRequest, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Outer.list");
        let shadow = fixture.0.join("RemoteNamed");
        let cache = fixture.0.join("cache");
        std::fs::create_dir_all(cache.join("include")).unwrap();
        let url = "http://127.0.0.1:9/include";
        std::fs::write(&root, format!("[Rule]\nRULE-SET,Outer.list,DIRECT\nFINAL,DIRECT\n[Ruleset RemoteNamed]\n#!include {url}\n")).unwrap();
        let original = "# retained\r\nRULE-SET,RemoteNamed\r\n";
        std::fs::write(&local, original).unwrap();
        std::fs::write(&shadow, "invalid-shadow\n").unwrap();
        std::fs::write(
            remote_cache::cache_file(&cache, "include", url),
            "[Ruleset RemoteNamed]\nDOMAIN,remote.example.test\n",
        )
        .unwrap();
        let navigation = NestedRuleResourceReadRequest {
            declaration: DomainSetReadRequest {
                path: root,
                source_path: fixture.0.join("Example.conf"),
                section: "Rule".into(),
                arg: None,
                line: 2,
                expected_raw_line: "RULE-SET,Outer.list,DIRECT\n".into(),
                installed_dir: None,
            },
            selections: Vec::new(),
            refresh: false,
        };
        assert!(crate::runtime::read_rule_resource(navigation.declaration.clone()).is_err());
        let document = read_cached_editable_rule_resource(&cache, None, None, &navigation)
            .await
            .unwrap();
        assert_eq!(document["document"]["read_only"], false);
        let binding = document["namespace_binding"].as_str().unwrap();
        let mut request = NestedRuleResourceEditRequest {
            navigation,
            expected_resource_path: local.canonicalize().unwrap(),
            expected_binding: document["document"]["binding"].as_str().unwrap().into(),
            content: format!("{original}DOMAIN,added.example.test\r\n"),
        };
        let plan = plan_cached_rule_resource_edit(&cache, None, binding, &request)
            .await
            .unwrap();
        assert_eq!(
            plan["documents"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|d| d["source"] != d["original"])
                .count(),
            1
        );
        request.content = "RULE-SET,Missing\n".into();
        assert!(
            plan_cached_rule_resource_edit(&cache, None, binding, &request)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(local).unwrap(), original);
        assert_eq!(std::fs::read_to_string(shadow).unwrap(), "invalid-shadow\n");
    }

    #[tokio::test]
    async fn resolved_named_sources_save_only_local_section_and_reject_stale_cache() {
        use crate::runtime::{
            DomainSetReadRequest, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
            RuleResourceSelection, RuleResourceSourceRequest,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Local.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir_all(cache.join("include")).unwrap();
        std::fs::create_dir_all(cache.join("ruleset")).unwrap();
        let url = "http://127.0.0.1:9/include";
        let rules_url = "http://127.0.0.1:9/rules";
        let root_source = format!(
            "[Rule]\nRULE-SET,Shared,DIRECT\nFINAL,DIRECT\n[Ruleset Shared]\n#!include Local.conf\n#!include {url}\n"
        );
        let local_source = "# retained\r\n[Ruleset Shared]\r\nDOMAIN,local.example.test\r\n[Host]\r\nkept.example.test = server:system\r\n";
        let remote_path = remote_cache::cache_file(&cache, "include", url);
        let remote_source = format!("[Ruleset Shared]\nRULE-SET,{rules_url}\n");
        let rules_path = remote_cache::cache_file(&cache, "ruleset", rules_url);
        std::fs::write(&root, &root_source).unwrap();
        std::fs::write(&local, local_source).unwrap();
        std::fs::write(&remote_path, &remote_source).unwrap();
        std::fs::write(&rules_path, "DOMAIN,remote.example.test\n").unwrap();
        let mut navigation = NestedRuleResourceReadRequest {
            declaration: DomainSetReadRequest {
                path: root.clone(),
                source_path: root.clone(),
                section: "Rule".into(),
                arg: None,
                line: 2,
                expected_raw_line: "RULE-SET,Shared,DIRECT\n".into(),
                installed_dir: None,
            },
            selections: Vec::new(),
            refresh: false,
        };
        let merged = read_cached_editable_rule_resource(&cache, None, None, &navigation)
            .await
            .unwrap();
        assert_eq!(merged["document"]["read_only"], true);
        assert!(
            merged["document"]["content"]
                .as_str()
                .unwrap()
                .contains(rules_url)
        );
        let binding = merged["namespace_binding"].as_str().unwrap();
        let remote_entry = crate::profile::ruleset_profile_entries(
            merged["document"]["content"].as_str().unwrap(),
            "Shared",
        )
        .unwrap()
        .into_iter()
        .find(|entry| {
            entry
                .definition
                .as_ref()
                .is_some_and(|definition| definition.rule_type == "RULE-SET")
        })
        .unwrap();
        let mut remote_navigation = navigation.clone();
        remote_navigation.selections.push(RuleResourceSelection {
            expected_path: merged["document"]["path"].as_str().unwrap().into(),
            expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
            line: remote_entry.line,
            expected_raw_line: remote_entry.raw_line,
            source_path: None,
        });
        let remote = read_cached_resolved_local_rule_resource(
            &cache,
            None,
            None,
            Some(binding),
            &crate::runtime::LocalRuleResourceSnapshotRequest {
                navigation: remote_navigation,
                selections: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert!(remote.document.read_only);
        assert_eq!(remote.document.content, "DOMAIN,remote.example.test\n");
        let sources = read_cached_rule_resource_sources(
            &cache,
            None,
            binding,
            &RuleResourceSourceRequest {
                declaration: navigation.declaration.clone(),
                selections: Vec::new(),
                expected_resource_path: merged["document"]["path"].as_str().unwrap().into(),
                expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
                source_path: None,
            },
        )
        .await
        .unwrap();
        assert!(
            sources["sources"]
                .as_array()
                .unwrap()
                .iter()
                .all(|source| !source["path"].as_str().unwrap().starts_with("http"))
        );
        assert!(
            sources["sources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|source| source["path"].as_str().unwrap()
                    == local.canonicalize().unwrap().to_str().unwrap())
        );
        navigation.selections.push(RuleResourceSelection {
            expected_path: merged["document"]["path"].as_str().unwrap().into(),
            expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
            line: 0,
            expected_raw_line: String::new(),
            source_path: Some(local.canonicalize().unwrap()),
        });
        let selected = read_cached_editable_rule_resource(&cache, None, Some(binding), &navigation)
            .await
            .unwrap();
        assert_eq!(selected["document"]["read_only"], false);
        let mut request = NestedRuleResourceEditRequest {
            navigation: navigation.clone(),
            expected_resource_path: local.canonicalize().unwrap(),
            expected_binding: selected["document"]["binding"].as_str().unwrap().into(),
            content: local_source.replace("local.example.test", "updated.example.test"),
        };
        let plan = plan_cached_rule_resource_edit(&cache, None, binding, &request)
            .await
            .unwrap();
        let documents: Vec<crate::profile::PolicyFileEdit> =
            serde_json::from_value(plan["documents"].clone()).unwrap();
        assert_eq!(
            documents.iter().filter(|d| d.original != d.source).count(),
            1
        );
        assert_eq!(
            documents
                .iter()
                .map(|d| &d.path)
                .collect::<BTreeSet<_>>()
                .len(),
            documents.len()
        );
        assert_eq!(std::fs::read_to_string(&local).unwrap(), local_source);
        request.content = local_source.replace("DOMAIN,local.example.test", "RULE-SET,Shared");
        assert!(
            plan_cached_rule_resource_edit(&cache, None, binding, &request)
                .await
                .is_err()
        );
        std::fs::write(&rules_path, "RULE-SET,Shared\n").unwrap();
        assert!(
            read_cached_editable_rule_resource(&cache, None, Some(binding), &navigation)
                .await
                .is_err()
        );
        std::fs::write(&rules_path, "DOMAIN,remote.example.test\n").unwrap();
        for document in &documents {
            if document.original != document.source {
                std::fs::write(&document.path, &document.source).unwrap();
            }
        }
        let environment = plan["source_environment_binding"].as_str().unwrap();
        validate_cached_rule_resource_changes(
            &root,
            &cache,
            None,
            environment,
            &documents,
            Some("Shared"),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(
            std::fs::read_to_string(&remote_path).unwrap(),
            remote_source
        );
        assert!(
            std::fs::read_to_string(&local)
                .unwrap()
                .contains("[Host]\r\nkept.example.test = server:system\r\n")
        );
        std::fs::write(&rules_path, "DOMAIN,changed.example.test\n").unwrap();
        assert!(
            validate_cached_rule_resource_changes(
                &root,
                &cache,
                None,
                environment,
                &documents,
                Some("Shared")
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn local_resource_chains_cross_into_bound_cache_without_writes() {
        use crate::runtime::{
            DomainSetReadRequest, LocalRuleResourceSnapshotRequest, NestedRuleResourceReadRequest,
            RuleResourceSelection, read_rule_resource,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Outer.list");
        let cache = fixture.0.join("cache");
        std::fs::create_dir_all(cache.join("ruleset")).unwrap();
        let outer_url = "http://127.0.0.1:9/outer";
        let leaf_url = "http://127.0.0.1:9/leaf";
        let source = format!(
            "[Rule]\nRULE-SET,Outer.list,DIRECT\nFINAL,DIRECT\n[Ruleset Named]\nDOMAIN-SET,{leaf_url}\n"
        );
        let local_source = format!("# retained\r\nRULE-SET,{outer_url}\r\n");
        std::fs::write(&root, &source).unwrap();
        std::fs::write(&local, &local_source).unwrap();
        let outer_path = remote_cache::cache_file(&cache, "ruleset", outer_url);
        let leaf_path = remote_cache::cache_file(&cache, "ruleset", leaf_url);
        std::fs::write(&outer_path, "RULE-SET,Named\r\n").unwrap();
        std::fs::write(&leaf_path, ".example.test\r\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Outer.list,DIRECT\n".into(),
            installed_dir: None,
        };
        let document = read_rule_resource(declaration.clone()).unwrap();
        let entry = &document.entries[0];
        let mut request = LocalRuleResourceSnapshotRequest {
            navigation: NestedRuleResourceReadRequest {
                declaration,
                refresh: false,
                selections: vec![RuleResourceSelection {
                    expected_path: document.path,
                    expected_binding: document.binding,
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    source_path: None,
                }],
            },
            selections: Vec::new(),
        };
        let outer = read_cached_local_rule_resource(&cache, None, None, &request)
            .await
            .unwrap();
        assert!(outer.document.read_only);
        assert_eq!(outer.document.content, "RULE-SET,Named\r\n");
        let binding = outer.binding;
        let entry = crate::profile::ruleset_resource_entries(&outer.document.content)
            .unwrap()
            .remove(0);
        request.selections.push(RuleResourceSelection {
            expected_path: outer.document.path,
            expected_binding: outer.document.binding,
            line: entry.line,
            expected_raw_line: entry.raw_line,
            source_path: None,
        });
        let named = read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
            .await
            .unwrap();
        assert_eq!(named.document.ruleset_name.as_deref(), Some("Named"));
        let entry = &named.document.entries[0];
        request.selections.push(RuleResourceSelection {
            expected_path: named.document.path,
            expected_binding: named.document.binding,
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            source_path: None,
        });
        let leaf = read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
            .await
            .unwrap();
        assert!(leaf.document.read_only);
        assert_eq!(leaf.document.content, ".example.test\r\n");
        assert_eq!(leaf.document.resource_type, "DOMAIN-SET");
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&local).unwrap(), local_source);
        let old = std::fs::read_to_string(&leaf_path).unwrap();
        std::fs::write(&leaf_path, ".changed.example.test\n").unwrap();
        assert!(
            read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
                .await
                .is_err()
        );
        std::fs::write(&leaf_path, old).unwrap();
        std::fs::write(&local, format!("# changed\r\nRULE-SET,{outer_url}\r\n")).unwrap();
        assert!(
            read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
                .await
                .is_err()
        );
        std::fs::write(&local, &local_source).unwrap();
        request.selections.clear();
        request.navigation.selections[0].expected_raw_line = format!("RULE-SET,{leaf_url}\r\n");
        assert!(
            read_cached_local_rule_resource(&cache, None, None, &request)
                .await
                .is_err()
        );
        request.navigation.selections[0].expected_raw_line = format!("RULE-SET,{outer_url}\r\n");
        std::fs::remove_file(&outer_path).unwrap();
        assert!(
            read_cached_local_rule_resource(&cache, None, None, &request)
                .await
                .is_err()
        );
        assert!(!outer_path.exists());
        assert!(!cache.join("remote-cache.lock").exists());
    }

    #[tokio::test]
    async fn cached_nested_rule_resources_bind_the_complete_selected_namespace() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir_all(cache.join("ruleset")).unwrap();
        let outer_url = "http://127.0.0.1:9/outer";
        let leaf_url = "http://127.0.0.1:9/leaf";
        std::fs::write(&root, format!("[Rule]\nRULE-SET,Named,DIRECT\nFINAL,DIRECT\n[Ruleset Named]\nRULE-SET,{outer_url}\n")).unwrap();
        std::fs::write(
            remote_cache::cache_file(&cache, "ruleset", outer_url),
            format!("# retained\r\nDOMAIN-SET,{leaf_url}\r\n"),
        )
        .unwrap();
        let leaf_path = remote_cache::cache_file(&cache, "ruleset", leaf_url);
        std::fs::write(&leaf_path, ".example.test\r\n").unwrap();
        let view = read_cached_section_view(&root, &cache, None, "Rule", None, None)
            .await
            .unwrap();
        let binding = view["binding"].as_str().unwrap();
        let entry = crate::profile::rule_profile_entries(view["source"].as_str().unwrap())
            .unwrap()
            .remove(0);
        let mut request = crate::runtime::RuleResourceViewRequest {
            section: "Rule".into(),
            arg: None,
            source_id: None,
            source_path: None,
            line: entry.line,
            expected_raw_line: entry.raw_line,
            selections: Vec::new(),
        };
        let named = read_cached_rule_resource(&root, &cache, None, binding, &request)
            .await
            .unwrap();
        let entry = crate::profile::ruleset_profile_entries(&named.content, "Named")
            .unwrap()
            .remove(0);
        request
            .selections
            .push(crate::runtime::RuleResourceSelection {
                expected_path: named.path,
                source_path: None,
                expected_binding: named.binding,
                line: entry.line,
                expected_raw_line: entry.raw_line,
            });
        let outer = read_cached_rule_resource(&root, &cache, None, binding, &request)
            .await
            .unwrap();
        let entry = crate::profile::ruleset_resource_entries(&outer.content)
            .unwrap()
            .remove(0);
        request
            .selections
            .push(crate::runtime::RuleResourceSelection {
                expected_path: outer.path,
                source_path: None,
                expected_binding: outer.binding,
                line: entry.line,
                expected_raw_line: entry.raw_line,
            });
        let leaf = read_cached_rule_resource(&root, &cache, None, binding, &request)
            .await
            .unwrap();
        assert_eq!(leaf.content, ".example.test\r\n");
        assert!(leaf.read_only);
        assert_eq!(leaf.resource_type, "DOMAIN-SET");
        std::fs::write(&leaf_path, ".changed.example.test\n").unwrap();
        assert!(
            read_cached_rule_resource(&root, &cache, None, binding, &request)
                .await
                .is_err()
        );
        std::fs::remove_file(&leaf_path).unwrap();
        let changed = read_cached_section_view(&root, &cache, None, "Rule", None, None)
            .await
            .unwrap();
        assert!(
            read_cached_rule_resource(
                &root,
                &cache,
                None,
                changed["binding"].as_str().unwrap(),
                &request
            )
            .await
            .is_err()
        );
        assert!(!cache.join("remote-cache.lock").exists());
    }

    #[tokio::test]
    async fn cached_rule_resources_preserve_raw_text_and_bind_cache_changes() {
        let directory = std::env::temp_dir().join(format!(
            "spike-rule-resource-preview-{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(directory.join("cache/ruleset")).unwrap();
        std::fs::create_dir_all(directory.join("cache/include")).unwrap();
        let root = directory.join("Example.conf");
        let cache = directory.join("cache");
        let rules = "http://127.0.0.1:9/rules?token=mock-secret";
        let include = "http://127.0.0.1:9/include";
        std::fs::write(
            &root,
            format!("[Rule]\nRULE-SET,{rules},DIRECT\nFINAL,DIRECT\n[Host]\n#!include {include}\n"),
        )
        .unwrap();
        let raw = "# original\r\nDOMAIN,example.test\r\n\r\n";
        let rules_path = remote_cache::cache_file(&cache, "ruleset", rules);
        std::fs::write(&rules_path, raw).unwrap();
        std::fs::write(
            remote_cache::cache_file(&cache, "include", include),
            format!("[Host]\nRULE-SET:{rules} = server:system\n"),
        )
        .unwrap();
        for section in ["Rule", "Host"] {
            let view = read_cached_section_view(&root, &cache, None, section, None, None)
                .await
                .unwrap();
            let source = view["source"].as_str().unwrap();
            let (line, expected_raw_line) = if section == "Rule" {
                let entry = crate::profile::rule_profile_entries(source)
                    .unwrap()
                    .remove(0);
                (entry.line, entry.raw_line)
            } else {
                let entry = crate::profile::host_profile_entries(source)
                    .unwrap()
                    .remove(0);
                (entry.line, entry.raw_line)
            };
            let mut request = crate::runtime::RuleResourceViewRequest {
                section: section.into(),
                arg: None,
                source_id: None,
                source_path: None,
                line,
                expected_raw_line,
                selections: Vec::new(),
            };
            let binding = view["binding"].as_str().unwrap();
            let document = read_cached_rule_resource(&root, &cache, None, binding, &request)
                .await
                .unwrap();
            assert_eq!(document.content, raw);
            assert!(document.read_only);
            assert_eq!(document.resource_type, "RULE-SET");
            assert!(!document.path.to_string_lossy().contains("mock-secret"));
            if section == "Host" {
                request.source_id = Some(view["remote_sources"][0]["id"].as_str().unwrap().into());
                assert_eq!(
                    read_cached_rule_resource(&root, &cache, None, binding, &request)
                        .await
                        .unwrap()
                        .content,
                    raw
                );
                request.source_id = Some("unrelated".into());
                assert!(
                    read_cached_rule_resource(&root, &cache, None, binding, &request)
                        .await
                        .is_err()
                );
                request.source_id = None;
            } else {
                request.source_path = Some(root.clone());
                assert_eq!(
                    read_cached_rule_resource(&root, &cache, None, binding, &request)
                        .await
                        .unwrap()
                        .content,
                    raw
                );
                let other = directory.join("Other.conf");
                std::fs::copy(&root, &other).unwrap();
                request.source_path = Some(other);
                assert!(
                    read_cached_rule_resource(&root, &cache, None, binding, &request)
                        .await
                        .is_err()
                );
                request.source_path = None;
            }
            request.expected_raw_line = "stale".into();
            assert!(
                read_cached_rule_resource(&root, &cache, None, binding, &request)
                    .await
                    .is_err()
            );
            std::fs::write(&rules_path, "DOMAIN,changed.example.test\n").unwrap();
            assert!(
                read_cached_section_view(&root, &cache, None, section, None, Some(binding))
                    .await
                    .is_err()
            );
            std::fs::write(&rules_path, raw).unwrap();
        }
        std::fs::remove_file(&rules_path).unwrap();
        let view = read_cached_section_view(&root, &cache, None, "Rule", None, None)
            .await
            .unwrap();
        let entry = crate::profile::rule_profile_entries(view["source"].as_str().unwrap())
            .unwrap()
            .remove(0);
        let request = crate::runtime::RuleResourceViewRequest {
            section: "Rule".into(),
            arg: None,
            source_id: None,
            source_path: None,
            line: entry.line,
            expected_raw_line: entry.raw_line,
            selections: Vec::new(),
        };
        assert!(
            read_cached_rule_resource(
                &root,
                &cache,
                None,
                view["binding"].as_str().unwrap(),
                &request
            )
            .await
            .is_err()
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
    use std::fs;

    #[tokio::test]
    async fn rule_resource_error_ids_allow_empty_ruleset_wildcard_after_deletion() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let child = fixture.0.join("Child.dconf");
        let cache = fixture.0.join("cache");
        fs::write(&root, "[Ruleset *]\n#!include Child.dconf\n[WireGuard *]\n#!include Child.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
        fs::write(&child, "[WireGuard Retained]\nmtu=1280\n").unwrap();
        let policy = remote_cache::RemoteFetchPolicy::default();
        let loaded = load(&root, &ParseOptions::default(), &cache, None, &policy)
            .await
            .unwrap();
        input_fingerprints(&loaded.profile, &root, &cache, None).unwrap();
        assert_eq!(
            rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"],
            serde_json::json!([])
        );
    }

    #[tokio::test]
    async fn rule_resource_error_ids_detect_removed_named_targets_without_exposing_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        for reference in [
            "[Rule]\nRULE-SET,Selected,DIRECT\nFINAL,DIRECT\n",
            "[Ruleset Other]\nRULE-SET,Selected\n[Rule]\nFINAL,DIRECT\n",
            "[Host]\nRULE-SET:Selected = server:system\n[Rule]\nFINAL,DIRECT\n",
        ] {
            let source = format!("[Ruleset Selected]\nDOMAIN,selected.example.test\n{reference}");
            fs::write(&root, &source).unwrap();
            let before = rule_resource_error_ids(&root, &cache, None).await.unwrap();
            assert_eq!(before["error_ids"], serde_json::json!([]));
            let deleted =
                crate::profile::delete_named_profile_section(&source, "Ruleset", "Selected")
                    .unwrap();
            fs::write(&root, &deleted).unwrap();
            let after = rule_resource_error_ids(&root, &cache, None).await.unwrap();
            let ids = after["error_ids"].as_array().unwrap();
            assert!(!ids.is_empty(), "{reference}");
            assert!(ids.iter().all(|id| id.as_str().is_some_and(
                |id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            )));
            assert_eq!(fs::read_to_string(&root).unwrap(), deleted);
        }
        let source = "[Ruleset Selected]\nDOMAIN,selected.example.test\n[Rule]\nRULE-SET,Missing,DIRECT\nFINAL,DIRECT\n";
        fs::write(&root, source).unwrap();
        let before = rule_resource_error_ids(&root, &cache, None).await.unwrap();
        assert!(!before["error_ids"].as_array().unwrap().is_empty());
        fs::write(
            &root,
            crate::profile::delete_named_profile_section(source, "Ruleset", "Selected").unwrap(),
        )
        .unwrap();
        assert_eq!(
            before,
            rule_resource_error_ids(&root, &cache, None).await.unwrap()
        );
    }

    #[tokio::test]
    async fn rule_resource_error_ids_use_cached_remote_named_sources_without_fetching() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let url = "https://source.example.test/named.conf";
        fs::write(
            &root,
            format!(
                "[Ruleset *]\n#!include {url}\n[Rule]\nRULE-SET,Selected,DIRECT\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Ruleset Selected]\nDOMAIN,selected.example.test\n",
        );
        assert_eq!(
            rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"],
            serde_json::json!([])
        );
        fs::write(&remote, "[Ruleset Other]\nDOMAIN,other.example.test\n").unwrap();
        assert!(
            !rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        fs::remove_file(remote).unwrap();
        assert!(rule_resource_error_ids(&root, &cache, None).await.is_err());
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-cached-editor-{:032x}",
                rand::random::<u128>()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn cache(&self, root: &Path, url: &str, text: &str) -> PathBuf {
            fs::create_dir_all(root.join("include")).unwrap();
            let path = remote_cache::cache_file(root, "include", url);
            fs::write(&path, text).unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn named_inventory_uses_includes_and_installed_modules_without_fetching_or_writing() {
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/rules?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        fs::write(modules.join("Feature.sgmodule"), "[Ruleset ModuleSet]\nDOMAIN,module.example.test\n[Ruleset EmptyModule]\n[WireGuard Tunnel]\nprivate-key = mock-secret\n").unwrap();
        fs::write(&root, format!("[Ruleset Root]\nDOMAIN,root.example.test\n#!include Members.conf\n#!include {url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n")).unwrap();
        let local = fixture.0.join("Members.conf");
        fs::write(&local, "[Ruleset Root]\nDOMAIN,local.example.test\n").unwrap();
        let cached = fixture.cache(
            &cache,
            &url,
            "[Ruleset Root]\nDOMAIN,remote.example.test #!MACOS-ONLY\n",
        );
        let modified = fs::metadata(&cached).unwrap().modified().unwrap();
        let result =
            read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", None)
                .await
                .unwrap();
        assert_eq!(
            result["names"],
            serde_json::json!(["Root", "ModuleSet", "EmptyModule"])
        );
        assert_eq!(
            result["items"][0],
            serde_json::json!({"name":"Root","sources":[
                {"kind":"profile","display":"Example.conf"},
                {"kind":"local","display":"Members.conf"},
                {"kind":"remote","display":"127.0.0.1"}
            ]})
        );
        assert_eq!(
            result["items"][1],
            serde_json::json!({"name":"ModuleSet","sources":[
                {"kind":"module","display":"Feature"}
            ]})
        );
        assert_eq!(
            result["items"][2],
            serde_json::json!({"name":"EmptyModule","sources":[
                {"kind":"module","display":""}
            ]})
        );
        assert_eq!(result["kind"], "cached");
        assert!(result["revision"].is_null());
        assert!(!result.to_string().contains("mock-secret"));
        assert!(!result.to_string().contains("module.example.test"));
        for (name, present) in [
            ("ModuleSet", true),
            ("EmptyModule", true),
            ("Created", false),
        ] {
            let view = read_cached_section_view(
                &root,
                &cache,
                Some(&modules),
                "Ruleset",
                Some(name),
                None,
            )
            .await
            .unwrap();
            assert_eq!(view["has_section"], present, "{name}");
        }
        let binding = result["binding"].as_str().unwrap();
        read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", Some(binding))
            .await
            .unwrap();
        fs::write(&local, "[Ruleset Root]\nDOMAIN,changed.example.test\n").unwrap();
        assert!(
            read_cached_named_section_names(
                &root,
                &cache,
                Some(&modules),
                "Ruleset",
                Some(binding)
            )
            .await
            .is_err()
        );
        assert_eq!(fs::metadata(&cached).unwrap().modified().unwrap(), modified);
        assert!(!cache.join("remote-cache.lock").exists());
        fs::remove_file(&cached).unwrap();
        assert!(
            read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", None)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_tailscale_copy_materializes_remote_declarations_and_guards_module_sources() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::{
            BoundNamedTunnelProxyDraft, prepare_copied_named_tunnel_proxy,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        let module_source = "[General]\r\nloglevel = notify # module\r\n";
        fs::write(&module, module_source).unwrap();
        let url = "https://config.example.test/tunnel";
        let original = format!(
            "[Proxy]\r\nOriginal = tailscale,section-name=shared\r\n[Tailscale shared]\r\ninteractive-login = true\r\n#!include {url}\r\n[Module]\r\nFeature = modules/Feature.sgmodule\r\n[Rule]\r\nFINAL,DIRECT\r\n"
        );
        fs::write(&root, &original).unwrap();
        let root = root.canonicalize().unwrap();
        let remote_source = "[Tailscale shared]\r\ncontrol-url = https://control.example.test/ # remote\r\nmtu = 1280 #!MACOS-ONLY\r\n";
        let remote = fixture.cache(&cache, url, remote_source);
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &cache,
            Some(&modules),
            crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap(),
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.cached_sources.as_ref().unwrap();
        assert!(prepared.draft.sources.is_none());
        let fragment = &prepared.source[original.len()..];
        assert!(!fragment.contains("#!include"));
        assert!(fragment.contains("https://control.example.test/ # remote"));
        assert!(fragment.contains("mtu = 1280 #!MACOS-ONLY"));
        assert!(!fragment.contains("loglevel"));
        let entry = crate::profile::proxy_profile_entries(&original)
            .unwrap()
            .remove(0);
        let request = || BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: Some(modules.clone()),
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Independent".into(),
                definition: prepared.draft.definition.clone(),
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        };
        let plan = plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            request(),
            "shared",
        )
        .await
        .unwrap();
        verify_cached_named_tunnel_proxy_edit(&plan, None)
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), original);
        assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
        assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
        fs::write(&module, module_source.replace("notify", "debug")).unwrap();
        assert!(
            plan_cached_copied_named_tunnel_proxy_edit(
                &cache,
                &snapshot.namespace_binding,
                request(),
                "shared"
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn cached_wireguard_copy_materializes_bound_remote_and_module_declarations() {
        use super::super::named_tunnel_proxy_editor::ProxyDraftMutation;
        use super::super::named_tunnel_proxy_sources::{
            BoundNamedTunnelProxyDraft, PublishedNamedTunnelSource,
            prepare_copied_named_tunnel_proxy,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        let module_source = "#!arguments=mtu=1320&dns=192.0.2.54&label=default\r\n[WireGuard shared]\r\n# module comment %label%\r\n  mtu = %mtu% # module MTU %label%\r\ndns-server = %APPEND% %dns% # merged DNS %label%\r\n";
        fs::write(&module, module_source).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/tunnel?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let key = "01".repeat(32);
        let original = format!(
            "[Proxy]\r\nOriginal = wireguard, section-name=shared\r\n[WireGuard shared] # root header\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\r\n#!include {url}\r\n[Module]\r\nFeature = https://modules.example.test/feature.sgmodule,mtu=1340,label=first\r\nLocal = modules/Feature.sgmodule,mtu=1360,dns=192.0.2.55,label=second\r\n[Rule]\r\nFINAL,DIRECT\r\n"
        );
        fs::write(&root, &original).unwrap();
        let root = root.canonicalize().unwrap();
        let remote_source = "[WireGuard shared]\r\n# remote comment\r\n\r\nmtu = 1240\r\ndns-server = 192.0.2.53\r\nprefer-ipv6 = true #!MACOS-ONLY\r\n";
        let remote = fixture.cache(&cache, &url, remote_source);
        let modified = fs::metadata(&remote).unwrap().modified().unwrap();
        let definition =
            crate::profile::parse_proxy_definition("wireguard,section-name=shared").unwrap();
        let prepared =
            prepare_copied_named_tunnel_proxy(&root, &root, &cache, Some(&modules), definition)
                .await
                .unwrap();
        let snapshot = prepared.draft.cached_sources.as_ref().unwrap();
        assert!(prepared.draft.sources.is_none());
        assert!(prepared.source.starts_with(&original));
        assert!(
            prepared
                .source
                .contains("  mtu = 1360 # module MTU second\r\n")
        );
        assert!(
            prepared.source.contains(
                "dns-server = 192.0.2.53, 192.0.2.54, 192.0.2.55 # merged DNS second\r\n"
            )
        );
        assert!(prepared.source.contains("# remote comment\r\n"));
        assert!(prepared.source.contains("# module comment first\r\n"));
        assert!(prepared.source.contains("# module comment second\r\n"));
        let copied_entries =
            crate::profile::wireguard_profile_entries(&prepared.source, &snapshot.sources.name)
                .unwrap();
        assert!(
            copied_entries
                .iter()
                .any(|field| field.requirement.as_deref() == Some("#!MACOS-ONLY"))
        );
        assert!(!prepared.source[original.len()..].contains("#!include"));
        assert!(!prepared.source[original.len()..].contains("%APPEND%"));
        let entry = crate::profile::proxy_profile_entries(&original)
            .unwrap()
            .remove(0);
        let make_request = |snapshot: &CachedNamedTunnelProxySources| BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: Some(modules.clone()),
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Independent".into(),
                definition: prepared.draft.definition.clone(),
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        };
        let plan = plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            make_request(snapshot),
            "shared",
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), original);
        verify_cached_named_tunnel_proxy_edit(&plan, None)
            .await
            .unwrap();
        let publish = |restoring: bool| {
            plan.plan
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
                .map(|doc| {
                    let staging = doc.path.with_extension("staging");
                    fs::write(
                        &staging,
                        if restoring {
                            &doc.original
                        } else {
                            &doc.source
                        },
                    )
                    .unwrap();
                    fs::rename(&staging, &doc.path).unwrap();
                    PublishedNamedTunnelSource {
                        path: doc.path.clone(),
                        identity: super::super::profile_file_management::path_identity(&doc.path)
                            .unwrap()
                            .unwrap(),
                    }
                })
                .collect::<Vec<_>>()
        };
        let published = publish(false);
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .unwrap();
        assert_eq!(
            fs::read_to_string(&root).unwrap(),
            plan.plan
                .documents
                .iter()
                .find(|doc| doc.path == root)
                .unwrap()
                .source
        );
        let restored = publish(true);
        let rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &prepared.draft.definition,
            &snapshot.sources.binding,
        )
        .await
        .unwrap();
        assert!(
            plan_cached_copied_named_tunnel_proxy_edit(
                &cache,
                &snapshot.namespace_binding,
                make_request(snapshot),
                "shared"
            )
            .await
            .is_err()
        );
        plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &rebound.namespace_binding,
            make_request(&rebound),
            "shared",
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
        assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
        assert_eq!(fs::metadata(&remote).unwrap().modified().unwrap(), modified);
        fs::write(&module, module_source.replace("1320", "1360")).unwrap();
        assert!(
            plan_cached_copied_named_tunnel_proxy_edit(
                &cache,
                &rebound.namespace_binding,
                make_request(&rebound),
                "shared"
            )
            .await
            .is_err()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn named_tunnel_context_binds_complete_cached_references_and_module_fields() {
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/nodes?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Tunnel.dconf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
        let key = "01".repeat(32);
        let source = format!(
            "[Proxy]\nLocal = wireguard, section-name=shared\n#!include {url}\n[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n#!include Tunnel.dconf\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &source).unwrap();
        fs::write(&local, "[WireGuard shared]\nmtu = 1280\n").unwrap();
        let cached_path = fixture.cache(&cache, &url, "[Proxy]\nRemote = WireGuard, section-name=other, SECTION-NAME=shared #!MACOS-ONLY\nUnrelated = WireGuard, section-name=other\n");
        let modified = fs::metadata(&cached_path).unwrap().modified().unwrap();
        let definition =
            crate::profile::parse_proxy_definition("wireguard, section-name=shared").unwrap();
        let context = read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            None,
        )
        .await
        .unwrap();
        assert_eq!(context["references_complete"], true);
        assert_eq!(context["section"], "WireGuard");
        assert_eq!(context["name"], "shared");
        let nodes = context["shared_nodes"].as_array().unwrap();
        assert_eq!(
            nodes
                .iter()
                .map(|node| node["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["Local", "Remote"]
        );
        assert_eq!(nodes[1]["requirement"], "#!MACOS-ONLY");
        assert!(!nodes[1]["path"].as_str().unwrap().contains("mock-secret"));
        assert_eq!(
            nodes[1]["source_id"],
            hex::encode(Sha256::digest(url.as_bytes()))
        );
        let tunnel = context["tunnel_view"]["source"].as_str().unwrap();
        assert!(tunnel.contains("mtu = 1280"));
        assert!(tunnel.contains("prefer-ipv6 = true"));
        assert_eq!(
            context["tunnel_view"]["binding"],
            context["namespace_binding"]
        );
        assert!(context["tunnel_view"]["revision"].is_null());
        let binding = context["namespace_binding"].as_str().unwrap();
        let snapshot = read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(binding),
        )
        .await
        .unwrap();
        assert!(snapshot.sources.references_complete);
        assert_eq!(snapshot.sources.shared_nodes.len(), 2);
        assert!(
            snapshot
                .sources
                .documents
                .iter()
                .all(|document| !document.path.starts_with(&cache)
                    && !document.path.starts_with(&modules))
        );
        let make_draft = |acknowledge| {
            let entry = crate::profile::proxy_profile_entries(&source)
                .unwrap()
                .remove(0);
            super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: Some(modules.clone()),
                expected_binding: snapshot.sources.binding.clone(),
                mutation: super::super::named_tunnel_proxy_editor::ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: definition.clone(),
                },
                tunnel_sources: vec![
                    super::super::named_tunnel_proxy_editor::NamedTunnelSourceDraft {
                        blocks: vec![],
                        path: local.canonicalize().unwrap(),
                        section: "WireGuard".into(),
                        name: "shared".into(),
                        changes: vec![crate::profile::ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: "1280".into(),
                            value: Some("1300".into()),
                        }],
                        declarations: vec![],
                    },
                ],
                acknowledge_shared_references: acknowledge,
            }
        };
        assert!(
            plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(false))
                .await
                .is_err()
        );
        let plan = plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(true))
            .await
            .unwrap();
        verify_cached_named_tunnel_proxy_edit(&plan, None)
            .await
            .unwrap();
        assert_eq!(
            fs::read_to_string(&local).unwrap(),
            "[WireGuard shared]\nmtu = 1280\n"
        );
        let edited: Vec<_> = plan
            .plan
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .collect();
        assert_eq!(edited.len(), 1);
        assert_eq!(
            fs::metadata(&cached_path).unwrap().modified().unwrap(),
            modified
        );
        let replacement = fixture.0.join("published.dconf");
        fs::write(&replacement, &edited[0].source).unwrap();
        fs::rename(&replacement, &local).unwrap();
        let published = vec![
            super::super::named_tunnel_proxy_sources::PublishedNamedTunnelSource {
                path: local.canonicalize().unwrap(),
                identity: super::super::profile_file_management::fingerprint(&local, None)
                    .unwrap()
                    .identity
                    .unwrap(),
            },
        ];
        assert!(
            verify_cached_named_tunnel_proxy_edit(&plan, None)
                .await
                .is_err()
        );
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .unwrap();
        let remote_original = fs::read_to_string(&cached_path).unwrap();
        fs::write(
            &cached_path,
            format!("{remote_original}Added = wireguard, section-name=shared\n"),
        )
        .unwrap();
        assert!(
            verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
                .await
                .is_err()
        );
        fs::write(&cached_path, &remote_original).unwrap();
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .unwrap();
        fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = false\n").unwrap();
        assert!(
            verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
                .await
                .is_err()
        );
        fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
        fs::write(&local, "[WireGuard shared]\nmtu = 1280\n").unwrap();
        // Publication acquired a new inode, so the original namespace is stale.
        assert!(
            plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(true))
                .await
                .is_err()
        );
        let binding_context = read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            None,
        )
        .await
        .unwrap();
        let binding = binding_context["namespace_binding"].as_str().unwrap();
        read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(binding),
        )
        .await
        .unwrap();
        fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = false\n").unwrap();
        assert!(
            read_cached_named_tunnel_proxy_context(
                &root,
                &cache,
                Some(&modules),
                &definition,
                Some(binding)
            )
            .await
            .is_err()
        );
        fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
        read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(binding),
        )
        .await
        .unwrap();
        let replacement = fixture.0.join("replacement.sgmodule");
        fs::write(&replacement, fs::read(&module).unwrap()).unwrap();
        fs::rename(&replacement, &module).unwrap();
        assert!(
            read_cached_named_tunnel_proxy_context(
                &root,
                &cache,
                Some(&modules),
                &definition,
                Some(binding)
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert!(!cache.join("remote-cache.lock").exists());
        fs::remove_file(&cached_path).unwrap();
        let error = read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            None,
        )
        .await
        .unwrap_err();
        assert!(!error.to_string().contains("mock-secret"));
        assert!(!error.to_string().contains(&url));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_tunnel_views_distinguish_remote_module_and_effective_fields_without_writes() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        let module_source = "#!arguments=mtu=1320\n[WireGuard shared]\nmtu = %mtu%\ndns-server = %APPEND% 192.0.2.54\n";
        fs::write(&module, module_source).unwrap();
        let url = "https://nodes.example.test/tunnel?token=mock-secret";
        let overridden_url = "https://nodes.example.test/overridden";
        let key = "01".repeat(32);
        let source = format!(
            "[Proxy]\nLocal = wireguard, section-name=shared\n[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280 # keep\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n#!include {url}\n#!include {overridden_url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule,mtu=1340\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &source).unwrap();
        let remote_source = "[WireGuard shared]\nmtu = 1240\ndns-server = 192.0.2.53\nprefer-ipv6 = true #!MACOS-ONLY\n";
        let remote = fixture.cache(&cache, url, remote_source);
        let overridden_source = "[WireGuard shared]\nmtu = 1260\n";
        let overridden = fixture.cache(&cache, overridden_url, overridden_source);
        let modified = fs::metadata(&remote).unwrap().modified().unwrap();
        let definition =
            crate::profile::parse_proxy_definition("wireguard,section-name=shared").unwrap();
        let snapshot = read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            Some(&modules),
            &definition,
            None,
        )
        .await
        .unwrap();
        let projected = &snapshot.read_only_tunnel_sources;
        assert_eq!(projected.len(), 3);
        assert!(projected.iter().all(|view| view.read_only));
        assert_eq!(projected[0].kind, "remote");
        assert_eq!(projected[0].display_path, "nodes.example.test");
        assert_eq!(projected[0].id, hex::encode(Sha256::digest(url.as_bytes())));
        assert!(!projected[0].display_path.contains("mock-secret"));
        assert!(projected[0].source.contains("#!MACOS-ONLY"));
        assert!(projected[0].source.contains("mtu = 1240"));
        assert_eq!(projected[1].kind, "remote");
        assert!(projected[1].source.contains("mtu = 1260"));
        assert_eq!(projected[2].kind, "module");
        assert_eq!(projected[2].display_path, "Feature");
        assert!(projected[2].source.contains("mtu = 1340"));
        assert!(projected[2].source.contains("%APPEND%"));
        let effective = snapshot.tunnel_view["source"].as_str().unwrap();
        assert!(effective.contains("mtu = 1340"));
        assert!(effective.contains("dns-server = 192.0.2.53, 192.0.2.54"));
        assert!(effective.contains("#!MACOS-ONLY"));
        assert!(!effective.contains("%APPEND%"));
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
        assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
        assert_eq!(fs::read_to_string(&overridden).unwrap(), overridden_source);
        assert_eq!(fs::metadata(&remote).unwrap().modified().unwrap(), modified);
        assert!(!cache.join("remote-cache.lock").exists());
        fs::write(&module, module_source.replace("1320", "1360")).unwrap();
        assert!(
            read_cached_named_tunnel_proxy_sources(
                &root,
                &root,
                &cache,
                Some(&modules),
                &definition,
                Some(&snapshot.namespace_binding)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn cached_tunnel_rollback_rebinds_each_form_scope_and_rejects_external_changes() {
        use super::super::named_tunnel_proxy_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use super::super::named_tunnel_proxy_sources::{
            BoundNamedTunnelProxyDraft, PublishedNamedTunnelSource,
        };
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let tunnel = fixture.0.join("Shared.dconf");
        let other = fixture.0.join("Other.dconf");
        let url = "https://nodes.example.test/list?token=mock-secret";
        let source = format!(
            "[Proxy]\nLocal = tailscale, section-name=shared\nOther = tailscale, section-name=other\n#!include {url}\n[Tailscale shared]\nauth-key = mock-secret\n#!include Shared.dconf\n[Tailscale other]\nauth-key = mock-other-secret\n#!include Other.dconf\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &source).unwrap();
        fs::write(&tunnel, "[Tailscale shared]\nmtu = 1280\n").unwrap();
        fs::write(&other, "[Tailscale other]\nmtu = 1400\n").unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Proxy]\nRemote = tailscale, section-name=shared\n",
        );
        let definition =
            crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
        let other_definition =
            crate::profile::parse_proxy_definition("tailscale,section-name=other").unwrap();
        let snapshot =
            read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
                .await
                .unwrap();
        let other_snapshot = read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            None,
            &other_definition,
            Some(&snapshot.namespace_binding),
        )
        .await
        .unwrap();
        let make_draft = |snapshot: &CachedNamedTunnelProxySources| {
            let entry = crate::profile::proxy_profile_entries(&source)
                .unwrap()
                .remove(0);
            let mut definition = definition.clone();
            definition
                .parameters
                .push(("test-timeout".into(), "3".into()));
            BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: snapshot.sources.binding.clone(),
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition,
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    blocks: vec![],
                    path: tunnel.canonicalize().unwrap(),
                    section: "Tailscale".into(),
                    name: "shared".into(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: "1280".into(),
                        value: Some("1300".into()),
                    }],
                    declarations: vec![],
                }],
                acknowledge_shared_references: true,
            }
        };
        let plan = plan_cached_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            make_draft(&snapshot),
        )
        .await
        .unwrap();
        let publish = |restore: bool| {
            plan.plan
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
                .map(|doc| {
                    let temporary = doc.path.with_extension("transaction");
                    fs::write(
                        &temporary,
                        if restore { &doc.original } else { &doc.source },
                    )
                    .unwrap();
                    fs::rename(temporary, &doc.path).unwrap();
                    PublishedNamedTunnelSource {
                        path: doc.path.clone(),
                        identity: super::super::profile_file_management::fingerprint(
                            &doc.path, None,
                        )
                        .unwrap()
                        .identity
                        .unwrap(),
                    }
                })
                .collect::<Vec<_>>()
        };
        let published = publish(false);
        assert_eq!(published.len(), 2);
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &published,
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        let restored = publish(true);
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &published,
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &restored[..1],
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        let rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding,
        )
        .await
        .unwrap();
        let other_rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &other_definition,
            &other_snapshot.sources.binding,
        )
        .await
        .unwrap();
        assert_ne!(rebound.sources.binding, snapshot.sources.binding);
        assert_ne!(rebound.namespace_binding, snapshot.namespace_binding);
        assert_eq!(other_rebound.namespace_binding, rebound.namespace_binding);
        assert!(
            other_rebound
                .sources
                .documents
                .iter()
                .any(|doc| doc.path == other.canonicalize().unwrap())
        );
        assert!(
            plan_cached_named_tunnel_proxy_edit(
                &cache,
                &snapshot.namespace_binding,
                make_draft(&snapshot)
            )
            .await
            .is_err()
        );
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &rebound.namespace_binding,
            make_draft(&rebound),
        )
        .await
        .unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &restored,
                &root,
                &other_definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        fs::write(&other, "[Tailscale other]\nmtu = 1420\n").unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &restored,
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        fs::write(&other, "[Tailscale other]\nmtu = 1400\n").unwrap();
        let remote_original = fs::read_to_string(&remote).unwrap();
        fs::write(
            &remote,
            format!("{remote_original}Added = tailscale,section-name=shared\n"),
        )
        .unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &restored,
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        fs::write(&remote, &remote_original).unwrap();
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding,
        )
        .await
        .unwrap();
        let published = publish(false);
        let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
            .await
            .unwrap();
        generation.prepare_commit().unwrap();
        generation.commit().unwrap();
        assert!(
            verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
                .await
                .is_err()
        );
        verify_cached_named_tunnel_proxy_edit_publication(&plan, &published)
            .await
            .unwrap();
        assert!(
            verify_cached_named_tunnel_proxy_edit_publication(&plan, &[])
                .await
                .is_err()
        );
        assert!(
            verify_cached_named_tunnel_proxy_edit_publication(&plan, &restored)
                .await
                .is_err()
        );
        let restored = publish(true);
        let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
            .await
            .unwrap();
        generation.prepare_commit().unwrap();
        generation.commit().unwrap();
        let recovered = rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding,
        )
        .await
        .unwrap();
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &recovered.namespace_binding,
            make_draft(&recovered),
        )
        .await
        .unwrap();
        let read = CacheRead::open(&cache).await.unwrap();
        let current_remote = remote_cache::cache_file(&read.root, "include", url);
        fs::write(
            &current_remote,
            format!("{remote_original}Added = tailscale,section-name=shared\n"),
        )
        .unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
                &plan,
                &restored,
                &root,
                &definition,
                &snapshot.sources.binding,
            )
            .await
            .is_err()
        );
        fs::write(&current_remote, &remote_original).unwrap();
        let replacement = fixture.0.join("external.conf");
        fs::write(&replacement, &source).unwrap();
        fs::rename(&replacement, &root).unwrap();
        assert!(
            rebind_cached_named_tunnel_proxy_sources_after_rollback(
                &plan,
                &restored,
                &root,
                &definition,
                &snapshot.sources.binding
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
    }

    #[tokio::test]
    async fn cached_tunnel_plans_preserve_incomplete_reference_and_managed_source_protection() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let tunnel = fixture.0.join("Tunnel.dconf");
        let url = "https://nodes.example.test/list?token=mock-secret";
        let source = format!(
            "[Proxy]\nLocal = tailscale, section-name=shared\n#!include {url}\n[Tailscale shared]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &source).unwrap();
        fs::write(
            &tunnel,
            "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n",
        )
        .unwrap();
        let remote = fixture.cache(
            &cache,
            url,
            "[Proxy]\nUnknown = tailscale, section-name=\"unterminated\n",
        );
        let definition =
            crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
        let snapshot =
            read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
                .await
                .unwrap();
        assert!(!snapshot.sources.references_complete);
        let make_draft = |snapshot: &CachedNamedTunnelProxySources, path: PathBuf| {
            let entry = crate::profile::proxy_profile_entries(&source)
                .unwrap()
                .remove(0);
            super::super::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: snapshot.sources.binding.clone(),
                mutation: super::super::named_tunnel_proxy_editor::ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: definition.clone(),
                },
                tunnel_sources: vec![
                    super::super::named_tunnel_proxy_editor::NamedTunnelSourceDraft {
                        blocks: vec![],
                        path,
                        section: "Tailscale".into(),
                        name: "shared".into(),
                        changes: vec![crate::profile::ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: "1280".into(),
                            value: Some("1300".into()),
                        }],
                        declarations: vec![],
                    },
                ],
                acknowledge_shared_references: true,
            }
        };
        assert!(
            plan_cached_named_tunnel_proxy_edit(
                &cache,
                &snapshot.namespace_binding,
                make_draft(&snapshot, tunnel.canonicalize().unwrap())
            )
            .await
            .is_err()
        );
        fs::write(
            &remote,
            "[Proxy]\nRemote = tailscale, section-name=shared\n",
        )
        .unwrap();
        fs::write(&tunnel, "#!MANAGED-CONFIG https://profiles.example.test/tunnel\n[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n").unwrap();
        let managed =
            read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
                .await
                .unwrap();
        assert!(managed.sources.references_complete);
        assert!(
            managed
                .sources
                .tunnel_sources
                .iter()
                .any(|physical| physical.path == tunnel.canonicalize().unwrap()
                    && physical.read_only)
        );
        assert!(
            plan_cached_named_tunnel_proxy_edit(
                &cache,
                &managed.namespace_binding,
                make_draft(&managed, tunnel.canonicalize().unwrap())
            )
            .await
            .is_err()
        );
        assert!(
            plan_cached_named_tunnel_proxy_edit(
                &cache,
                &managed.namespace_binding,
                make_draft(&managed, remote.canonicalize().unwrap())
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert!(!cache.join("remote-cache.lock").exists());
    }

    #[tokio::test]
    async fn named_tunnel_context_rejects_invalid_reference_before_loading_sources() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Missing.conf");
        let cache = fixture.0.join("cache");
        for value in ["direct", "tailscale", "wireguard,section-name="] {
            let definition = crate::profile::parse_proxy_definition(value).unwrap();
            assert!(
                read_cached_named_tunnel_proxy_context(&root, &cache, None, &definition, None)
                    .await
                    .is_err()
            );
        }
        assert!(!root.exists());
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn cached_section_validation_shares_complete_field_checks_across_local_and_remote_sources()
     {
        let key = "01".repeat(32);
        let wireguard_local = format!("private-key = {key}\nself-ip = 192.0.2.2\n");
        let wireguard_remote = format!(
            "peer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n"
        );
        let wireguard_invalid = format!("private-key = {key}\nself-ip = 2001:db8::2\n");
        let secret = "00".repeat(16);
        let mtproto_remote = format!("interface = 127.0.0.1\nsecret = {secret}\n");
        let cases = [
            (
                "WireGuard",
                Some("Tunnel"),
                wireguard_local.as_str(),
                wireguard_remote.as_str(),
                wireguard_invalid.as_str(),
            ),
            (
                "Tailscale",
                Some("Network"),
                "hostname = example\n",
                "auth-key = mock-secret\n",
                "interactive-login = true\n",
            ),
            (
                "MTProto",
                None,
                "port = 1234\n",
                mtproto_remote.as_str(),
                "port = 0\n",
            ),
            (
                "Testing",
                None,
                "download-concurrency = 4\n",
                "upload-size-limit = 8MiB\n",
                "download-concurrency = 4\nupload-size-limit = 9MiB\n",
            ),
            (
                "DHCP",
                None,
                "min-lease-time = 600\n",
                "max-lease-time = 86400\n",
                "min-lease-time = 172800\n",
            ),
            (
                "Snell Server",
                None,
                "version = 6\n",
                "mode = unshaped\npsk = mock-secret\n",
                "version = 1\n",
            ),
            (
                "Ponte",
                None,
                "client-proxy-name = One\n",
                "server-proxy-name = DIRECT,One\n",
                "client-proxy-name = Missing\n",
            ),
            (
                "Ruleset",
                Some("Members"),
                "DOMAIN,local.example.test\n",
                "DOMAIN,remote.example.test\n",
                "RULE-SET,Missing\n",
            ),
        ];
        for (section, arg, local, upstream, invalid) in cases {
            let fixture = Fixture::new();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!(
                "http://{}/section?token=mock-secret",
                listener.local_addr().unwrap()
            );
            let root = fixture.0.join("Example.conf");
            let cache = fixture.0.join("cache");
            let header = format!(
                "[{section}{}]\n",
                arg.map_or(String::new(), |arg| format!(" {arg}"))
            );
            let source = format!(
                "{header}{local}#!include {url}\n[Proxy]\nOne = direct\n[Rule]\nFINAL,DIRECT\n"
            );
            fs::write(&root, &source).unwrap();
            let cached_path = fixture.cache(&cache, &url, &format!("{header}{upstream}"));
            let original_cache = fs::read(&cached_path).unwrap();
            let modified = fs::metadata(&cached_path).unwrap().modified().unwrap();
            let checked = validate_cached_section(&root, &cache, None, section, arg, None)
                .await
                .unwrap_or_else(|error| panic!("{section}: {error}"));
            assert_eq!(checked["valid"], true);
            assert!(!checked.to_string().contains("mock-secret"));
            validate_cached_section(
                &root,
                &cache,
                None,
                section,
                arg,
                checked["binding"].as_str(),
            )
            .await
            .unwrap();
            fs::write(&root, source.replace(local, invalid)).unwrap();
            let error = validate_cached_section(&root, &cache, None, section, arg, None)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "Cached section configuration is invalid",
                "{section}"
            );
            assert!(
                validate_cached_section(
                    &root,
                    &cache,
                    None,
                    section,
                    arg,
                    checked["binding"].as_str()
                )
                .await
                .is_err()
            );
            assert_eq!(fs::read(&cached_path).unwrap(), original_cache);
            assert_eq!(
                fs::metadata(&cached_path).unwrap().modified().unwrap(),
                modified
            );
            assert!(!cache.join("remote-cache.lock").exists());
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn editor_namespace_classification_finds_nested_remote_and_enabled_modules_without_writes()
     {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let child = fixture.0.join("Child.conf");
        let modules = fixture.0.join("modules");
        fs::write(
            &root,
            "[General]\n#!include Child.conf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        fs::write(&child, "[General]\nloglevel = info\n").unwrap();
        assert_eq!(
            file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
            false
        );
        assert!(!modules.exists());
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        fs::write(
            &child,
            format!(
                "[General]\n#!include http://{}/upstream?token=mock-secret\n",
                server.local_addr().unwrap()
            ),
        )
        .unwrap();
        let result = file_editor_namespace_info(&root, Some(&modules)).unwrap();
        assert_eq!(result["requires_cached_validation"], true);
        assert!(!result.to_string().contains("mock-secret"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
        fs::write(&child, "[General]\nloglevel = info\n").unwrap();
        fs::write(&root, "[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
        assert_eq!(
            file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
            true
        );
        fs::write(&root, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        let local = fixture.0.join("Local.sgmodule");
        fs::write(&local, "[General]\nloglevel = info\n").unwrap();
        catalog
            .set_local_instance(&local, Some(true), None)
            .unwrap();
        assert_eq!(
            file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
            true
        );
        catalog
            .set_local_instance(&local, Some(false), None)
            .unwrap();
        assert_eq!(
            file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
            false
        );
        fs::write(modules.join("index.json"), "{\"modules\":[{\"name\":\"Feature\",\"url\":\"https://modules.example.test/feature.sgmodule\",\"file\":\"Feature.sgmodule\",\"enabled\":true}]}\n").unwrap();
        assert_eq!(
            file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
            true
        );
        fs::write(modules.join("index.json"), "invalid").unwrap();
        assert!(file_editor_namespace_info(&root, Some(&modules)).is_err());
    }

    #[tokio::test]
    async fn cached_section_validation_requires_correct_names_and_bound_remote_members() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let include_url = "https://config.example.test/sets?token=mock-secret";
        let resource_url = "https://rules.example.test/members?token=mock-secret";
        fs::write(
            &root,
            format!("[Ruleset Members]\n#!include {include_url}\n[Rule]\nFINAL,DIRECT\n"),
        )
        .unwrap();
        fixture.cache(
            &cache,
            include_url,
            &format!("[Ruleset Members]\nRULE-SET,{resource_url}\n"),
        );
        fs::create_dir_all(cache.join("ruleset")).unwrap();
        let resource = remote_cache::cache_file(&cache, "ruleset", resource_url);
        fs::write(&resource, "DOMAIN,example.test\n").unwrap();
        let checked =
            validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
                .await
                .unwrap();
        for (section, arg) in [
            ("Ruleset", None),
            ("Ruleset", Some("Other")),
            ("DHCP", Some("Members")),
            ("Unknown", None),
        ] {
            let error = validate_cached_section(&root, &cache, None, section, arg, None)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "Cached section configuration is invalid");
        }
        fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
        assert!(
            validate_cached_section(
                &root,
                &cache,
                None,
                "Ruleset",
                Some("Members"),
                checked["binding"].as_str()
            )
            .await
            .is_err()
        );
        let nested_url = "https://rules.example.test/nested?token=mock-secret";
        fs::write(&resource, format!("RULE-SET,{nested_url}\n")).unwrap();
        assert!(
            validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
                .await
                .is_err()
        );
        let nested = remote_cache::cache_file(&cache, "ruleset", nested_url);
        fs::write(&nested, "DOMAIN,nested.example.test\n").unwrap();
        validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
            .await
            .unwrap();
        fs::remove_file(&nested).unwrap();
        fs::remove_file(&resource).unwrap();
        assert!(
            validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
                .await
                .is_err()
        );
        assert!(!cache.join("remote-cache.lock").exists());
    }

    #[tokio::test]
    async fn cached_server_module_validation_requires_complete_replacements() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let module = fixture.0.join("Server.sgmodule");
        let source = "[MTProto]\ninterface = 127.0.0.1\nport = 1083\nsecret = 0123456789abcdef0123456789abcdef\n[Snell Server]\nport = 6160\npsk = mock-old\nversion = 1\n[Module]\nServer = Server.sgmodule\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, source).unwrap();
        let replacement = "[MTProto]\ninterface = 127.0.0.1\nport = 1084\nsecret = 0123456789abcdef0123456789abcdef\n[Snell Server]\nport = 6161\npsk = mock-new\nversion = 6\nmode = unshaped\n";
        fs::write(&module, replacement).unwrap();
        let checked = validate_cached_section(&root, &cache, None, "MTProto", None, None)
            .await
            .unwrap();
        validate_cached_section(&root, &cache, None, "Snell Server", None, None)
            .await
            .unwrap();
        fs::write(
            &module,
            replacement.replace("secret = 0123456789abcdef0123456789abcdef\n", ""),
        )
        .unwrap();
        assert!(
            validate_cached_section(
                &root,
                &cache,
                None,
                "MTProto",
                None,
                checked["binding"].as_str()
            )
            .await
            .is_err()
        );
        let error = validate_cached_section(&root, &cache, None, "MTProto", None, None)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Cached section configuration is invalid");
        fs::write(&module, replacement.replace("psk = mock-new\n", "")).unwrap();
        let view = read_cached_section_view(&root, &cache, None, "Snell Server", None, None)
            .await
            .unwrap();
        assert!(!view["source"].as_str().unwrap().contains("psk ="));
        // Parse-only settings keep their existing field-validation boundary.
        validate_cached_section(&root, &cache, None, "Snell Server", None, None)
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), source);
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn cached_section_validation_merges_installed_fields_and_rejects_module_changes() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        let key = "01".repeat(32);
        let peer = format!(
            "[WireGuard Tunnel]\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n"
        );
        fs::write(&module, &peer).unwrap();
        fs::write(&root, format!("[WireGuard Tunnel]\nprivate-key = {key}\nself-ip = 192.0.2.2\ndns-server = 192.0.2.53\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n")).unwrap();
        let checked = validate_cached_section(
            &root,
            &cache,
            Some(&modules),
            "WireGuard",
            Some("Tunnel"),
            None,
        )
        .await
        .unwrap();
        fs::write(&module, peer.replace("192.0.2.0/24", "192.0.2.0/25")).unwrap();
        assert!(
            validate_cached_section(
                &root,
                &cache,
                Some(&modules),
                "WireGuard",
                Some("Tunnel"),
                checked["binding"].as_str()
            )
            .await
            .is_err()
        );
        validate_cached_section(
            &root,
            &cache,
            Some(&modules),
            "WireGuard",
            Some("Tunnel"),
            None,
        )
        .await
        .unwrap();
        fs::write(&module, peer.replace("192.0.2.0/24", "2001:db8::/32")).unwrap();
        let error = validate_cached_section(
            &root,
            &cache,
            Some(&modules),
            "WireGuard",
            Some("Tunnel"),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "Cached section configuration is invalid");
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn cached_edit_guard_allows_local_writes_and_rejects_changed_dependencies() {
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/upstream?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Local.conf");
        let cache = fixture.0.join("cache");
        let source = format!(
            "[Proxy]\n#!include {url}\n[General]\n#!include Local.conf\n[Rule]\nFINAL,One\n"
        );
        fs::write(&root, &source).unwrap();
        fs::write(&local, "[General]\nloglevel = info\n").unwrap();
        let upstream = fixture.cache(&cache, &url, "[Proxy]\nOne = direct\n");
        let modified = fs::metadata(&upstream).unwrap().modified().unwrap();
        let edited = [root.clone()];
        let before = validate_cached_document_edit(&root, &cache, None, &edited, None, None)
            .await
            .unwrap();
        let guard = before["guard_binding"].as_str().unwrap();
        let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
        let candidate = source.replace("FINAL,One", "FINAL,DIRECT");
        let replacement = fixture.0.join("Replacement.conf");
        fs::write(&replacement, &candidate).unwrap();
        fs::rename(&replacement, &root).unwrap();
        let after =
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .unwrap();
        assert_ne!(before["binding"], after["binding"]);
        assert_eq!(before["guard_binding"], after["guard_binding"]);
        assert_eq!(
            fs::metadata(&upstream).unwrap().modified().unwrap(),
            modified
        );
        fs::write(&local, "[General]\nloglevel = debug\n").unwrap();
        assert!(
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .is_err()
        );
        fs::write(&local, "[General]\nloglevel = info\n").unwrap();
        fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .is_err()
        );
        assert!(!after.to_string().contains("mock-secret"));
        assert!(!cache.join("remote-cache.lock").exists());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_edit_guard_preserves_old_errors_but_rejects_new_errors_and_graph_changes() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Members.conf");
        let cache = fixture.0.join("cache");
        let source = "[Proxy]\n#!include Members.conf\n[Rule]\nFINAL,Missing\n";
        fs::write(&root, source).unwrap();
        fs::write(&local, "[Proxy]\nOne = direct\n").unwrap();
        let edited = [root.clone(), local.clone()];
        let before = validate_cached_document_edit(&root, &cache, None, &edited, None, None)
            .await
            .unwrap();
        let guard = before["guard_binding"].as_str().unwrap();
        let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
        assert!(!errors.is_empty());
        assert!(errors.iter().all(|id| id.len() == 64));
        assert!(!before.to_string().contains("Missing"));
        fs::write(&local, "[Proxy]\nOne = reject\n").unwrap();
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .unwrap();
        fs::write(&root, source.replace("Missing", "One")).unwrap();
        let fixed =
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .unwrap();
        assert_eq!(fixed["error_ids"], serde_json::json!([]));
        fs::write(&root, source.replace("Missing", "NewMissing")).unwrap();
        assert!(
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .is_err()
        );
        fs::write(&root, "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n").unwrap();
        assert!(
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
                .await
                .is_err()
        );
        assert!(
            validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_edit_guard_rejects_unrelated_cache_and_installed_source_exclusions() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let module = modules.join("Feature.sgmodule");
        fs::write(&module, "[General]\nloglevel = info\n").unwrap();
        let url = "https://config.example.test/profile?token=mock-secret";
        fs::write(&root, format!("[Proxy]\n#!include {url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,One\n")).unwrap();
        let cached = fixture.cache(&cache, url, "[Proxy]\nOne = direct\n");
        let unrelated = fixture.0.join("Unrelated.conf");
        fs::write(&unrelated, "[Rule]\nFINAL,DIRECT\n").unwrap();
        for excluded in [unrelated, cached, module] {
            let error = validate_cached_document_edit(
                &root,
                &cache,
                Some(&modules),
                &[excluded],
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(!error.to_string().contains("mock-secret"));
        }
        #[cfg(unix)]
        {
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            assert!(
                validate_cached_document_edit(&root, &cache, Some(&modules), &[alias], None, None)
                    .await
                    .is_err()
            );
        }
        assert!(!cache.join("remote-cache.lock").exists());
    }

    #[tokio::test]
    async fn cached_edit_guard_rejects_cache_generation_and_module_index_changes() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        fs::write(&root, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let edited = [root.clone()];
        let before =
            validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
                .await
                .unwrap();
        let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
        let guard = before["guard_binding"].as_str().unwrap();
        let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
            .await
            .unwrap();
        generation.prepare_commit().unwrap();
        generation.commit().unwrap();
        assert!(
            validate_cached_document_edit(
                &root,
                &cache,
                Some(&modules),
                &edited,
                Some(guard),
                Some(&errors)
            )
            .await
            .is_err()
        );
        let before =
            validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
                .await
                .unwrap();
        fs::write(modules.join("index.json"), "{\"modules\":[]}\n").unwrap();
        assert!(
            validate_cached_document_edit(
                &root,
                &cache,
                Some(&modules),
                &edited,
                before["guard_binding"].as_str(),
                Some(&errors)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn publication_guard_allows_cache_generation_changes_but_preserves_dependency_checks() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Example.conf");
        let local = fixture.0.join("Local.conf");
        let cache = fixture.0.join("cache");
        let modules = fixture.0.join("modules");
        fs::create_dir(&modules).unwrap();
        let url = "https://nodes.example.test/list";
        let rules_url = "https://rules.example.test/list";
        let remote_source = "[Proxy]\nOne = direct\n";
        fs::write(&root, format!("[Proxy]\n#!include {url}\n[General]\n#!include Local.conf\n[Rule]\nRULE-SET,{rules_url},DIRECT\nFINAL,One\n")).unwrap();
        fs::write(&local, "[General]\nloglevel = info\n").unwrap();
        fixture.cache(&cache, url, remote_source);
        let rules = remote_cache::cache_file(&cache, "ruleset", rules_url);
        fs::create_dir_all(rules.parent().unwrap()).unwrap();
        fs::write(&rules, "DOMAIN,example.test\n").unwrap();
        let edited = [root.clone()];
        let before =
            validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
                .await
                .unwrap();
        let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
        let strict = before["guard_binding"].as_str().unwrap();
        let publication = before["publication_guard_binding"].as_str().unwrap();
        let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
            .await
            .unwrap();
        generation.prepare_commit().unwrap();
        generation.commit().unwrap();
        assert!(
            validate_cached_document_edit(
                &root,
                &cache,
                Some(&modules),
                &edited,
                Some(strict),
                Some(&errors)
            )
            .await
            .is_err()
        );
        let check = || {
            validate_cached_document_edit_with_guard(
                &root,
                &cache,
                Some(&modules),
                &edited,
                Some(publication),
                Some(&errors),
                CachedEditGuardKind::Publication,
            )
        };
        assert!(check().await.is_ok());
        let read = CacheRead::open(&cache).await.unwrap();
        let remote = remote_cache::cache_file(&read.root, "include", url);
        let rules = remote_cache::cache_file(&read.root, "ruleset", rules_url);
        fs::write(&remote, "[Proxy]\nOne = reject\n").unwrap();
        assert!(check().await.is_err());
        fs::write(&remote, remote_source).unwrap();
        fs::write(&rules, "DOMAIN,other.example.test\n").unwrap();
        assert!(check().await.is_err());
        fs::write(&rules, "DOMAIN,example.test\n").unwrap();
        assert!(check().await.is_ok());
        fs::write(modules.join("index.json"), "{\"modules\":[]}\n").unwrap();
        assert!(check().await.is_err());
        fs::remove_file(modules.join("index.json")).unwrap();
        let replacement = fixture.0.join("Replacement.conf");
        fs::write(&replacement, fs::read(&local).unwrap()).unwrap();
        fs::rename(replacement, &local).unwrap();
        assert!(check().await.is_err());
    }

    #[tokio::test]
    async fn managed_linked_initialization_seeds_missing_cache_and_preserves_existing_upstream() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let url = format!("http://{address}/folder/../managed?token=mock-secret");
        let normalized_url = format!("http://{address}/managed?token=mock-secret");
        let original = fixture.0.join("Original.conf");
        let candidate = fixture.0.join("Linked.conf");
        let cache = fixture.0.join("cache");
        let source = format!(
            "#!MANAGED-CONFIG {url}\n[General]\nloglevel = debug\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n"
        );
        let selected = [
            crate::profile::LinkedProfileSection {
                name: "Proxy".into(),
                arg: None,
            },
            crate::profile::LinkedProfileSection {
                name: "Rule".into(),
                arg: None,
            },
        ];
        let editable = [crate::profile::LinkedProfileSection {
            name: "General".into(),
            arg: None,
        }];
        let linked =
            crate::profile::linked_managed_profile_edit_copy(&source, &selected, &editable)
                .unwrap();
        fs::write(&original, &source).unwrap();
        fs::write(&candidate, &linked).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&original)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(1800))
            .unwrap();
        let original_modified = fs::metadata(&original).unwrap().modified().unwrap();
        let checked = initialize_managed_linked_document(
            &original, &source, &candidate, &selected, &editable, &cache, None,
        )
        .await
        .unwrap();
        validate_cached_document(&candidate, &cache, None, checked["binding"].as_str())
            .await
            .unwrap();
        let active = CacheRead::open(&cache).await.unwrap().root.clone();
        let cached = remote_cache::cache_file(&active, "include", &normalized_url);
        let initialized_generation = active.clone();
        assert_eq!(fs::read_to_string(&cached).unwrap(), source);
        assert_eq!(
            fs::metadata(&cached).unwrap().modified().unwrap(),
            original_modified
        );
        let upstream = "[Proxy]\nTwo = reject\n[Rule]\nFINAL,Two\n";
        fs::write(&cached, upstream).unwrap();
        initialize_managed_linked_document(
            &original, &source, &candidate, &selected, &editable, &cache, None,
        )
        .await
        .unwrap();
        let active = CacheRead::open(&cache).await.unwrap().root.clone();
        assert_eq!(active, initialized_generation);
        assert_eq!(
            fs::read_to_string(remote_cache::cache_file(
                &active,
                "include",
                &normalized_url
            ))
            .unwrap(),
            upstream
        );
        assert_eq!(fs::read_to_string(&original).unwrap(), source);
        assert_eq!(fs::read_to_string(&candidate).unwrap(), linked);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn managed_linked_initialization_rejects_changed_files_and_does_not_publish_invalid_cache()
     {
        let fixture = Fixture::new();
        let original = fixture.0.join("Original.conf");
        let candidate = fixture.0.join("Linked.conf");
        let cache = fixture.0.join("cache");
        let url = "https://config.example.test/managed?token=mock-secret";
        let source =
            format!("#!MANAGED-CONFIG {url}\n[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n");
        let selected = [crate::profile::LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        }];
        let editable = [crate::profile::LinkedProfileSection {
            name: "General".into(),
            arg: None,
        }];
        let linked =
            crate::profile::linked_managed_profile_edit_copy(&source, &selected, &editable)
                .unwrap();
        fs::write(&original, &source).unwrap();
        fs::write(&candidate, "keep").unwrap();
        assert!(
            initialize_managed_linked_document(
                &original, &source, &candidate, &selected, &editable, &cache, None
            )
            .await
            .is_err()
        );
        assert!(!cache.exists());
        fs::write(&candidate, &linked).unwrap();
        let cached = fixture.cache(&cache, url, "[Rule]\nFINAL,Missing\n");
        let baseline = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
            .await
            .unwrap();
        baseline.prepare_commit().unwrap();
        baseline.commit().unwrap();
        let before = CacheRead::open(&cache).await.unwrap().root.clone();
        let error = initialize_managed_linked_document(
            &original, &source, &candidate, &selected, &editable, &cache, None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!error.contains("mock-secret"));
        assert_eq!(CacheRead::open(&cache).await.unwrap().root.clone(), before);
        assert_eq!(
            fs::read_to_string(cached).unwrap(),
            "[Rule]\nFINAL,Missing\n"
        );
        assert_eq!(fs::read_to_string(candidate).unwrap(), linked);
        assert_eq!(fs::read_to_string(original).unwrap(), source);
    }

    #[tokio::test]
    async fn cached_document_summary_counts_complete_local_and_remote_declarations() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Profile.conf");
        let cache = fixture.0.join("cache");
        let child = fixture.0.join("Child.conf");
        let remote = "https://config.example.test/summary";
        fs::write(
            &child,
            "[Proxy]\nOne = direct\n[Rule]\nDOMAIN,local.example.test,One #!MACOS-ONLY\n",
        )
        .unwrap();
        fs::write(&path, format!("[Proxy]\n#!include Child.conf, {remote}\n[Rule]\n#!include Child.conf, {remote}\nFINAL,DIRECT\n")).unwrap();
        fixture.cache(
            &cache,
            remote,
            "[Proxy]\nTwo = reject\n[Rule]\nDOMAIN,remote.example.test,Two #!IOS-ONLY\n",
        );
        let original = fs::read(&path).unwrap();
        let checked = validate_cached_document(&path, &cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["summary"]["rule_declarations"], 3);
        assert_eq!(checked["summary"]["proxies"], 2);
        assert_eq!(fs::read(&path).unwrap(), original);
        let empty = fixture.0.join("Empty.conf");
        fs::write(&empty, "[General]\nloglevel = warning\n").unwrap();
        let empty = validate_cached_document(&empty, &cache, None, None)
            .await
            .unwrap();
        assert_eq!(empty["summary"]["rule_declarations"], 0);
        assert_eq!(empty["summary"]["proxies"], 0);
    }

    #[tokio::test]
    async fn cached_document_validation_binds_complete_references_without_writes_or_fetches() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/source?token=mock-secret",
            server.local_addr().unwrap()
        );
        let path = fixture.0.join("Linked.conf");
        let cache = fixture.0.join("cache");
        fs::write(&path, format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,Remote\n[Script]\n#!include {url}\n[Host]\nexample.test = script:Resolver\n")).unwrap();
        let upstream =
            "[Proxy]\nRemote = direct\n[Script]\nResolver = type=dns,script-path=missing.js\n";
        let cached_file = fixture.cache(&cache, &url, upstream);
        let modified = fs::metadata(&cached_file).unwrap().modified().unwrap();
        let checked = validate_cached_document(&path, &cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let binding = checked["binding"].as_str().unwrap();
        validate_cached_document(&path, &cache, None, Some(binding))
            .await
            .unwrap();
        assert!(!checked.to_string().contains("mock-secret"));
        assert_eq!(
            fs::metadata(&cached_file).unwrap().modified().unwrap(),
            modified
        );
        assert!(!cache.join("remote-cache.lock").exists());
        fs::write(
            &cached_file,
            "[Proxy]\nRemote = direct\n[Script]\nResolver = type=generic,script-path=missing.js\n",
        )
        .unwrap();
        assert!(
            validate_cached_document(&path, &cache, None, Some(binding))
                .await
                .is_err()
        );
        let error = validate_cached_document(&path, &cache, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid declarations or references"));
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains(&url));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_document_validation_rejects_missing_remote_and_changed_local_sources() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Linked.conf");
        let local = fixture.0.join("Proxy.conf");
        let cache = fixture.0.join("cache");
        fs::write(&path, "[Proxy]\n#!include Proxy.conf\n[Rule]\nFINAL,One\n").unwrap();
        fs::write(&local, "[Proxy]\nOne = direct\n").unwrap();
        let checked = validate_cached_document(&path, &cache, None, None)
            .await
            .unwrap();
        fs::write(&local, "[Proxy]\nOne = reject\n").unwrap();
        assert!(
            validate_cached_document(&path, &cache, None, checked["binding"].as_str())
                .await
                .is_err()
        );
        assert!(!cache.exists());
        fs::write(&path, "[Proxy]\n#!include https://config.example.test/source?token=mock-secret\n[Rule]\nFINAL,One\n").unwrap();
        let error = validate_cached_document(&path, &cache, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("https://"));
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn cached_named_view_distinguishes_missing_and_empty_imported_sections() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let mut source = String::new();
        let mut local = String::new();
        let mut remote = String::new();
        let url = "https://config.example.test/sections";
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            source.push_str(&format!(
                "[{section} Root]\n[{section} *]\n#!include Shared.dconf\n#!include {url}\n"
            ));
            local.push_str(&format!("[{section} Local]\n"));
            remote.push_str(&format!("[{section} Remote]\n"));
        }
        fs::write(&root, source).unwrap();
        fs::write(fixture.0.join("Shared.dconf"), local).unwrap();
        fixture.cache(&cache, url, &remote);
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            for (name, present) in [
                ("Root", true),
                ("Local", true),
                ("Remote", true),
                ("Created", false),
            ] {
                let view = read_cached_section_view(&root, &cache, None, section, Some(name), None)
                    .await
                    .unwrap();
                assert_eq!(view["kind"], "cached");
                assert_eq!(view["has_section"], present, "{section} {name}");
                assert_eq!(view["source"], format!("[{section} {name}]\n"));
            }
        }
    }

    #[tokio::test]
    async fn nested_cached_preview_never_connects_and_binding_rejects_changed_sources() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/main?token=mock-secret",
            server.local_addr().unwrap()
        );
        let nested = format!("http://{}/nested", server.local_addr().unwrap());
        let path = fixture.0.join("Inactive.conf");
        let cache = fixture.0.join("cache");
        fs::write(
            &path,
            format!("[Host]\nlocal.example.test = 192.0.2.1\n#!include {url}\n"),
        )
        .unwrap();
        let cached = fixture.cache(
            &cache,
            &url,
            "[Host]\nremote.example.test = 192.0.2.2 #!MACOS-ONLY\n#!include nested\n",
        );
        fixture.cache(&cache, &nested, "[Host]\nnested.example.test = 192.0.2.3\n");
        let modified = fs::metadata(&cached).unwrap().modified().unwrap();
        let view = read_cached_section_view(
            &path,
            &cache,
            Some(&fixture.0.join("missing-modules")),
            "Host",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(view["kind"], "cached");
        assert!(view["revision"].is_null());
        assert_eq!(view["remote_sources"].as_array().unwrap().len(), 2);
        assert!(view["source"].as_str().unwrap().contains("#!MACOS-ONLY"));
        assert!(!view["remote_sources"].to_string().contains("mock-secret"));
        assert_eq!(fs::metadata(&cached).unwrap().modified().unwrap(), modified);
        assert!(!cache.join("remote-cache.lock").exists());
        assert!(!fixture.0.join("missing-modules").exists());
        let binding = view["binding"].as_str().unwrap();
        read_cached_section_view(&path, &cache, None, "Host", None, Some(binding))
            .await
            .unwrap();
        fs::write(&cached, "[Host]\nchanged.example.test = 192.0.2.4\n").unwrap();
        assert!(
            read_cached_section_view(&path, &cache, None, "Host", None, Some(binding))
                .await
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_ip_rewrite_views_preserve_order_and_read_only_source_bindings() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Profile.conf");
        let cache = fixture.0.join("cache");
        let url = "https://config.example.test/ip-rewrite";
        fs::write(
            &root,
            format!("[IP Rewrite]\n192.0.2.1 = reflect\n#!include {url}\n192.0.2.0/24 = drop\n[Module]\nRewrite = Rewrite.sgmodule\n[Rule]\nFINAL,DIRECT\n"),
        )
        .unwrap();
        fs::write(
            fixture.0.join("Rewrite.sgmodule"),
            "[IP Rewrite]\n2001:db8::/32 = reject #!IOS-ONLY\n",
        )
        .unwrap();
        let remote = "[IP Rewrite]\r\n192.0.2.2 = reject # retained\r\n";
        let remote_path = fixture.cache(&cache, url, remote);
        let view = read_cached_section_view(&root, &cache, None, "IP Rewrite", None, None)
            .await
            .unwrap();
        let source = view["source"].as_str().unwrap();
        let positions = [
            "2001:db8::/32 = reject",
            "192.0.2.1 = reflect",
            "192.0.2.2 = reject",
            "192.0.2.0/24 = drop",
        ]
        .map(|line| source.find(line).unwrap());
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(source.contains("#!IOS-ONLY"));
        let binding = view["binding"].as_str().unwrap();
        let id = hex::encode(Sha256::digest(url.as_bytes()));
        let document =
            read_cached_source_document(&root, &cache, None, "IP Rewrite", None, &id, binding)
                .await
                .unwrap();
        assert_eq!(document["source"], remote);
        assert_eq!(document["read_only"], true);
        assert_eq!(document["binding"], binding);
        fs::write(remote_path, "[IP Rewrite]\n192.0.2.2 = drop\n").unwrap();
        assert!(
            read_cached_section_view(&root, &cache, None, "IP Rewrite", None, Some(binding))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cached_documents_preserve_raw_bytes_empty_origins_and_section_bindings() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Profile.conf");
        let cache = fixture.0.join("cache");
        let empty_url = "https://config.example.test/empty";
        let full_url = "https://config.example.test/full?token=mock-secret";
        fs::write(
            &root,
            format!("[Host]\n#!include {empty_url}, {full_url}\n"),
        )
        .unwrap();
        let empty = "# empty source comment\r\n[Host]\r\n# no mappings\r\n";
        let full = "# original source comment\r\n[Host]\r\nremote.example.test = 192.0.2.2 #!MACOS-ONLY\r\n[Proxy]\r\nUnused = direct\r\n";
        fixture.cache(&cache, empty_url, empty);
        let full_path = fixture.cache(&cache, full_url, full);
        let view = read_cached_section_view(&root, &cache, None, "Host", None, None)
            .await
            .unwrap();
        let sources = view["remote_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert!(
            sources
                .iter()
                .all(|source| source["document_available"] == true)
        );
        let binding = view["binding"].as_str().unwrap();
        let empty_id = hex::encode(Sha256::digest(empty_url.as_bytes()));
        let full_id = hex::encode(Sha256::digest(full_url.as_bytes()));
        assert_eq!(sources[0]["id"], empty_id);
        let empty_view =
            read_cached_source_document(&root, &cache, None, "Host", None, &empty_id, binding)
                .await
                .unwrap();
        assert_eq!(empty_view["source"], empty);
        assert_eq!(empty_view["read_only"], true);
        assert!(empty_view["revision"].is_null());
        let document =
            read_cached_source_document(&root, &cache, None, "Host", None, &full_id, binding)
                .await
                .unwrap();
        assert_eq!(document["source"], full);
        assert_eq!(document["binding"], binding);
        assert!(!view["source"].as_str().unwrap().contains("Unused"));
        assert!(
            read_cached_source_document(&root, &cache, None, "Proxy", None, &full_id, binding)
                .await
                .is_err()
        );
        assert!(
            read_cached_source_document(
                &root,
                &cache,
                None,
                "Host",
                None,
                &"0".repeat(64),
                binding
            )
            .await
            .is_err()
        );
        fs::write(
            full_path,
            full.replace("original source comment", "changed comment only"),
        )
        .unwrap();
        assert!(
            read_cached_source_document(&root, &cache, None, "Host", None, &full_id, binding)
                .await
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
    }

    #[tokio::test]
    async fn missing_cache_is_read_only_and_does_not_expose_resource_credentials() {
        let fixture = Fixture::new();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let path = fixture.0.join("Inactive.conf");
        let cache = fixture.0.join("missing-cache");
        fs::write(
            &path,
            format!(
                "[Host]\n#!include http://{}/private?token=mock-secret\n",
                server.local_addr().unwrap()
            ),
        )
        .unwrap();
        let error = read_cached_section_view(&path, &cache, None, "Host", None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("unavailable"));
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("private"));
        assert!(!cache.exists());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn generation_and_installed_module_sources_are_bound_without_runtime_startup() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Profile.conf");
        fs::write(
            &path,
            "[Host]\n#!include https://config.example.test/host\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let cache = fixture.0.join("cache");
        let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
        fixture.cache(
            &generation,
            "https://config.example.test/host",
            "[Host]\nfirst.example.test = 192.0.2.1\n",
        );
        fs::write(generation.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
        )
        .unwrap();
        let modules = fixture.0.join("modules");
        let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
        catalog
            .install(
                "Mock",
                "https://config.example.test/module",
                b"#!name=Mock\n[General]\nloglevel = verbose\n",
            )
            .unwrap();
        let index = fs::read(modules.join("index.json")).unwrap();
        let view = read_cached_section_view(&path, &cache, Some(&modules), "General", None, None)
            .await
            .unwrap();
        assert_eq!(view["has_section"], true);
        assert!(
            view["source"]
                .as_str()
                .unwrap()
                .contains("loglevel = verbose")
        );
        assert_eq!(fs::read(modules.join("index.json")).unwrap(), index);
        let successor = cache.join("remote-generations/g-00000000000000000000000000000002");
        fixture.cache(
            &successor,
            "https://config.example.test/host",
            "[Host]\nsecond.example.test = 192.0.2.2\n",
        );
        fs::write(successor.join("generation.lock"), "").unwrap();
        fs::write(
            cache.join("remote-cache.json"),
            r#"{"schema_version":1,"generation":"g-00000000000000000000000000000002"}"#,
        )
        .unwrap();
        assert!(
            read_cached_section_view(
                &path,
                &cache,
                Some(&modules),
                "General",
                None,
                view["binding"].as_str()
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("changed")
        );
        let current =
            read_cached_section_view(&path, &cache, Some(&modules), "General", None, None)
                .await
                .unwrap();
        catalog.set_enabled("Mock", false).unwrap();
        assert!(
            read_cached_section_view(
                &path,
                &cache,
                Some(&modules),
                "General",
                None,
                current["binding"].as_str()
            )
            .await
            .is_err()
        );
    }
}
