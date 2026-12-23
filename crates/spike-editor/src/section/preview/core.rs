use crate::profile::{ParseOptions, Profile};
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache, remote_include};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub(super) enum CachedEditGuardKind {
    Generation,
    Publication,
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

pub(crate) struct CachedEditorModules {
    parsed: Profile,
    instance_arguments: crate::profile::ModuleInstanceArguments,
    source_arguments: crate::profile::ModuleSourceArguments,
    pub(crate) sources: Vec<crate::profile::ModuleResolvedDeclaration>,
}

pub(super) fn prepare_cached_editor_modules(
    root: &Path,
    installed_dir: Option<&Path>,
) -> Result<CachedEditorModules> {
    prepare_cached_editor_modules_with(root, installed_dir, &ParseOptions::default())
}

/// [`prepare_cached_editor_modules`] reading the root with `options`.
pub(super) fn prepare_cached_editor_modules_with(
    root: &Path,
    installed_dir: Option<&Path>,
    options: &ParseOptions,
) -> Result<CachedEditorModules> {
    let parsed = crate::profile::parse_file(root, options)?;
    prepare_bound_editor_modules(parsed, root, installed_dir)
}

pub(crate) fn prepare_bound_editor_modules(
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

pub(super) fn empty_profile() -> Profile {
    Profile {
        path: None,
        meta: Vec::new(),
        sections: Vec::new(),
        expanded_includes: Vec::new(),
        include_requirements: Vec::new(),
        conversion_notes: Vec::new(),
    }
}

pub(crate) fn validate_editor_section(section: &str, arg: Option<&str>) -> Result<()> {
    crate::profile::profile_section_view_source(&empty_profile(), section, arg, None)
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

pub(crate) struct CachedSources {
    pub(crate) root: PathBuf,
    pub(crate) loaded: remote_include::ProfileWithDocuments,
    pub(crate) binding: String,
    environment_binding: String,
    pub(crate) lease: CacheRead,
}

impl CachedSources {
    pub(super) fn environment_binding(&self) -> &str {
        &self.environment_binding
    }
}

impl CachedEditorModules {
    pub(super) fn into_parts(
        self,
    ) -> (
        Profile,
        crate::profile::ModuleInstanceArguments,
        crate::profile::ModuleSourceArguments,
        Vec<crate::profile::ModuleResolvedDeclaration>,
    ) {
        (
            self.parsed,
            self.instance_arguments,
            self.source_arguments,
            self.sources,
        )
    }
}

pub(super) fn resource_namespace(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
) -> Result<crate::section::domain_set::BoundResourceNamespace> {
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
        let bytes = spike_profile_files::read::read_rule_resource_file(&path)?;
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
    Ok(crate::section::domain_set::BoundResourceNamespace {
        profile: cached.loaded.profile.clone(),
        remote_includes,
        documents: documents.into_values().collect(),
    })
}

pub(crate) async fn resource_expand_options(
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

pub(super) fn validate_resource_namespace(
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

pub(crate) fn resource_expansions<'a>(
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

/// Options for requests about a whole document, which may be a YAML
/// configuration read as the profile it converts to.
pub(crate) fn document_options() -> ParseOptions {
    ParseOptions {
        yaml_config: true,
        ..ParseOptions::default()
    }
}

pub(crate) async fn load_cached_sources(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
) -> Result<CachedSources> {
    load_cached_sources_with(
        path,
        cache_root,
        installed_dir,
        expected_binding,
        &ParseOptions::default(),
    )
    .await
}

/// [`load_cached_sources`] reading the root with `options`.
pub(crate) async fn load_cached_sources_with(
    path: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_binding: Option<&str>,
    options: &ParseOptions,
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
    let first = load(&root, options, &lease.root, installed_dir, &policy).await?;
    let inputs = input_fingerprints(&first.profile, &root, &lease.root, installed_dir)
        .map_err(|_| anyhow::anyhow!("Cached configuration sources changed; reload the sources"))?;
    let second = load(&root, options, &lease.root, installed_dir, &policy).await?;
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

pub(super) async fn load(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    policy: &remote_cache::RemoteFetchPolicy,
) -> Result<remote_include::ProfileWithDocuments> {
    let load = remote_include::RemoteLoadOptions {
        cache_only: true,
        cache_writes: false,
        installed_dir,
        retain_documents: true,
        ..remote_include::RemoteLoadOptions::new(cache_root, policy)
    };
    remote_include::load_profile_documents(path, options, load)
    .await
    // Parser and loader contexts can contain source URLs or raw declarations.
    // This private editor error must be safe for native UI presentation.
    .map_err(|_| anyhow::anyhow!("Cached configuration sources are unavailable or invalid; update the resources and retry"))
}

pub(crate) fn input_fingerprints(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<BTreeMap<PathBuf, String>> {
    input_fingerprints_with_resources(profile, root, cache_root, installed_dir, BTreeSet::new())
}

pub(super) fn resolved_module_paths(
    root: &Path,
    installed_dir: Option<&Path>,
) -> Result<BTreeSet<PathBuf>> {
    // Callers have already loaded the root with their own options; a YAML
    // configuration converts to a profile without modules.
    let mut discovery = crate::profile::parse_file(root, &document_options())?;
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

pub(super) fn input_fingerprints_with_resources(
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

pub(super) fn input_fingerprints_with_scope(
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
            let bytes = spike_profile_files::read::read_file(&physical)?;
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

pub(crate) fn fingerprint_bytes(path: &Path, bytes: &[u8]) -> Result<String> {
    let canonical = path.canonicalize()?;
    let identity = spike_fs::identity::path_identity(path)?;
    let mut digest = Sha256::new();
    digest.update(canonical.as_os_str().as_encoded_bytes());
    for part in identity.into_iter().flatten() {
        digest.update(part.to_le_bytes());
    }
    digest.update(bytes);
    Ok(hex::encode(digest.finalize()))
}

pub(super) fn fingerprint(path: &Path) -> Result<String> {
    fingerprint_bytes(path, &spike_profile_files::read::read_file(path)?)
}

pub(super) fn optional_fingerprint(path: &Path) -> Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(_) => fingerprint(path).map(Some),
    }
}

pub(super) async fn read_cached_rule_text(cached: &CachedSources, value: String) -> Result<String> {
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
