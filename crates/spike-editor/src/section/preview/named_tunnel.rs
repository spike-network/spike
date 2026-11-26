use super::core::*;
use super::documents::{
    validate_cached_document_edit, validate_cached_document_edit_with_guard,
    validate_cached_section,
};
use crate::file::management::file_editor_namespace_info;
use crate::profile::{ParseOptions, Profile};
use crate::runtime::provider::remote_cache;
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(serde::Serialize)]
pub struct CachedNamedTunnelProxySources {
    pub sources: crate::file::named_tunnel_sources::NamedTunnelProxySources,
    pub namespace_binding: String,
    pub tunnel_view: Value,
    pub read_only_tunnel_sources: Vec<ReadOnlyNamedTunnelProjection>,
}

#[derive(serde::Serialize)]
pub struct NewNamedTunnelProxyDraft {
    pub definition: crate::profile::ProxyDefinition,
    pub sources: Option<crate::file::named_tunnel_sources::NamedTunnelProxySources>,
    pub cached_sources: Option<CachedNamedTunnelProxySources>,
}

#[derive(serde::Serialize)]
pub struct CopiedNamedTunnelProxyDraft {
    pub draft: NewNamedTunnelProxyDraft,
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
    mut definition: crate::profile::ProxyDefinition,
) -> Result<CopiedNamedTunnelProxyDraft> {
    ensure!(
        definition.protocol.eq_ignore_ascii_case("wireguard")
            || definition.protocol.eq_ignore_ascii_case("tailscale"),
        "Independent copy requires a named tunnel node"
    );
    let original_name = crate::profile::proxy_editor_presentation(&definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    definition
        .parameters
        .retain(|(key, _)| !key.eq_ignore_ascii_case("section-name"));
    let draft = prepare_new_named_tunnel_proxy(
        profile_path,
        proxy_path,
        cache_root,
        installed_dir,
        definition,
    )
    .await?;
    let seed = if let Some(snapshot) = draft.sources.as_ref() {
        crate::file::named_tunnel_sources::local_named_tunnel_copy_seed(snapshot, &original_name)?
    } else if let Some(cached) = draft.cached_sources.as_ref() {
        cached_named_tunnel_copy_seed(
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
    for expected in &snapshot.fingerprints {
        ensure!(
            crate::file::management::fingerprint(&expected.path, None)
                .map_err(|_| anyhow!("Configuration source is unavailable"))?
                == *expected,
            "Configuration source identity or contents changed; reopen the editor"
        );
    }
    crate::profile_source_edit::recheck_targets(&snapshot.source_targets)?;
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

fn allocate_named_tunnel_name(profile: &Profile, section: &str) -> Result<String> {
    let mut names = crate::profile::profile_named_section_names(profile, section)
        .map_err(anyhow::Error::msg)?;
    for block in profile.sections_named("Proxy") {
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
    (1..=reserved.len() + 1)
        .map(|index| {
            if index == 1 {
                section.to_owned()
            } else {
                format!("{section} {index}")
            }
        })
        .find(|candidate| !reserved.contains(&candidate.to_ascii_lowercase()))
        .ok_or_else(|| anyhow!("Named tunnel namespace is exhausted"))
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
    let name = allocate_named_tunnel_name(&cached.loaded.profile, section)?;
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
    let local = crate::file::named_tunnel_sources::read_named_tunnel_proxy_sources(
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
    pub plan: crate::file::named_tunnel_sources::BoundNamedTunnelProxyEditPlan,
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
    let mut sources = crate::file::named_tunnel_sources::read_named_tunnel_proxy_sources(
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

fn collect_readonly_tunnel_origins(
    cached: &CachedSources,
    sources: &crate::file::named_tunnel_sources::NamedTunnelProxySources,
) -> Result<Vec<(PathBuf, PathBuf, bool)>> {
    let local: BTreeSet<_> = sources
        .tunnel_sources
        .iter()
        .map(|source| source.path.clone())
        .collect();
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
    Ok(origins)
}

fn project_readonly_tunnel_origin(
    cached: &CachedSources,
    sources: &crate::file::named_tunnel_sources::NamedTunnelProxySources,
    origin: PathBuf,
    canonical: PathBuf,
    remote: bool,
) -> Result<ReadOnlyNamedTunnelProjection> {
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
        String::from_utf8(spike_profile_files::read::read_file(&canonical)?)?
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
    Ok(ReadOnlyNamedTunnelProjection {
        id: hex::encode(Sha256::digest(origin.as_os_str().as_encoded_bytes())),
        kind,
        display_path,
        source,
        read_only: true,
    })
}

fn project_module_tunnel_sources(
    modules: CachedEditorModules,
    sources: &crate::file::named_tunnel_sources::NamedTunnelProxySources,
) -> Result<Vec<ReadOnlyNamedTunnelProjection>> {
    let mut projections = Vec::new();
    for declaration in modules.sources {
        let path = &declaration.source.path;
        let text = String::from_utf8(spike_profile_files::read::read_file(path)?)?;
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
    Ok(projections)
}

fn read_only_named_tunnel_projections(
    cached: &CachedSources,
    sources: &crate::file::named_tunnel_sources::NamedTunnelProxySources,
    installed_dir: Option<&Path>,
) -> Result<Vec<ReadOnlyNamedTunnelProjection>> {
    let modules = prepare_cached_editor_modules(&cached.root, installed_dir)?;
    let origins = collect_readonly_tunnel_origins(cached, sources)?;
    let mut projections = Vec::new();
    for (origin, canonical, remote) in origins {
        projections.push(project_readonly_tunnel_origin(
            cached, sources, origin, canonical, remote,
        )?);
    }
    projections.extend(project_module_tunnel_sources(modules, sources)?);
    ensure!(
        projections.len() <= 128,
        "Named tunnel projections exceed the source limit"
    );
    Ok(projections)
}

pub(super) fn named_tunnel_effective_source(
    profile: &Profile,
    section: &str,
    name: &str,
) -> Result<String> {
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

pub(super) fn bind_cached_named_tunnel_sources(
    sources: &mut crate::file::named_tunnel_sources::NamedTunnelProxySources,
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
    draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
) -> Result<CachedNamedTunnelProxyEditPlan> {
    plan_cached_named_tunnel_proxy_edit_inner(cache_root, expected_namespace_binding, draft, None)
        .await
}

pub async fn plan_cached_copied_named_tunnel_proxy_edit(
    cache_root: &Path,
    expected_namespace_binding: &str,
    draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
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
    draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft,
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
        crate::file::named_tunnel_sources::validate_copy_origin(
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
        crate::file::named_tunnel_sources::plan_named_tunnel_proxy_edit_from_sources_with_seed(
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

fn strip_value_origins(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.remove("file");
            for value in fields.values_mut() {
                strip_value_origins(value);
            }
        }
        Value::Array(values) => {
            for value in values {
                strip_value_origins(value);
            }
        }
        _ => {}
    }
}

fn profile_semantics_without_origins(profile: &Profile) -> Result<Value> {
    let mut profile = profile.clone();
    for section in &mut profile.sections {
        section
            .entries
            .retain(|entry| !matches!(entry, crate::profile::Entry::Comment { .. }));
    }
    let mut value = serde_json::to_value(profile)?;
    strip_value_origins(&mut value);
    Ok(value)
}

fn collect_copy_seed_module_texts(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
    origins: &BTreeSet<PathBuf>,
    options: &ParseOptions,
) -> Result<BTreeMap<PathBuf, String>> {
    let modules = prepare_cached_editor_modules(&cached.root, installed_dir)?;
    let mut module_texts = BTreeMap::new();
    let mut module_bytes = 0usize;
    for declaration in modules.sources {
        let path = declaration.source.path;
        let canonical = path.canonicalize()?;
        let text = String::from_utf8(spike_profile_files::read::read_file(&path)?)?;
        let expanded = crate::profile::expand_module_source_arguments(
            &text,
            &path,
            options,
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
    Ok(module_texts)
}

async fn cached_named_tunnel_copy_seed(
    sources: &crate::file::named_tunnel_sources::NamedTunnelProxySources,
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
    ensure!(
        profile_semantics_without_origins(&annotated.profile)?
            == profile_semantics_without_origins(&cached.loaded.profile)?
            && annotated.remote_documents == cached.loaded.remote_documents,
        "Copy namespace changed during materialization"
    );
    crate::file::named_tunnel_sources::validate_copy_namespace(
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
    let module_texts = collect_copy_seed_module_texts(&cached, installed_dir, &origins, &options)?;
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
                spike_profile_files::read::read_file(&path)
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
    let fragment = crate::file::named_tunnel_sources::materialize_copy_fragment(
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
    crate::file::named_tunnel_sources::append_copy_fragment(sources, &fragment)
}

/// Check file identities and full cached dependencies around a native transaction.
/// Published text also passes section-specific validation against the same binding.
pub async fn verify_cached_named_tunnel_proxy_edit(
    envelope: &CachedNamedTunnelProxyEditPlan,
    published: Option<&[crate::file::named_tunnel_sources::PublishedNamedTunnelSource]>,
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
    published: &[crate::file::named_tunnel_sources::PublishedNamedTunnelSource],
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
    published: Option<&[crate::file::named_tunnel_sources::PublishedNamedTunnelSource]>,
    kind: CachedEditGuardKind,
) -> Result<Value> {
    crate::file::named_tunnel_sources::verify_named_tunnel_proxy_edit_sources(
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
    crate::file::named_tunnel_sources::verify_named_tunnel_proxy_edit_sources(
        &envelope.plan,
        published,
    )?;
    Ok(validation)
}

/// Recover only a publisher's guarded rollback. Restored bytes and identities,
/// unchanged cached dependencies, and the original window scope must all match.
pub async fn rebind_cached_named_tunnel_proxy_sources_after_rollback(
    envelope: &CachedNamedTunnelProxyEditPlan,
    restored: &[crate::file::named_tunnel_sources::PublishedNamedTunnelSource],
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
    restored: &[crate::file::named_tunnel_sources::PublishedNamedTunnelSource],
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

fn verify_restored_named_tunnel_plan(
    plan: &crate::file::named_tunnel_sources::BoundNamedTunnelProxyEditPlan,
    restored: &[crate::file::named_tunnel_sources::PublishedNamedTunnelSource],
) -> Result<()> {
    ensure!(
        plan.documents.len() <= 128,
        "Configuration publication plan exceeds the limit"
    );
    crate::profile_source_edit::verify_profile_source_edit(
        &plan.documents,
        &plan.fingerprints,
        &plan.source_targets,
        crate::profile_source_edit::ProfileSourceEditPhase::Restored(restored),
    )
}

async fn rebind_cached_named_tunnel_proxy_sources_with_guard(
    envelope: &CachedNamedTunnelProxyEditPlan,
    restored: &[crate::file::named_tunnel_sources::PublishedNamedTunnelSource],
    proxy_path: &Path,
    definition: &crate::profile::ProxyDefinition,
    expected_binding: &str,
    kind: CachedEditGuardKind,
) -> Result<CachedNamedTunnelProxySources> {
    verify_restored_named_tunnel_plan(&envelope.plan, restored)?;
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
    verify_restored_named_tunnel_plan(&envelope.plan, restored)?;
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

fn collect_shared_tunnel_nodes(
    cached: &CachedSources,
    section: &str,
    name: &str,
) -> (Vec<Value>, bool) {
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
                    == Some(name)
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
    (shared_nodes, references_complete)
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
    let (shared_nodes, references_complete) = collect_shared_tunnel_nodes(&cached, section, &name);
    let mut tunnel_view = crate::section::view::loaded_section_view(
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
