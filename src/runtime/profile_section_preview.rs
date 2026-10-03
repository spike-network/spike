//! Private, cache-only editor projections. No data plane is constructed.

use crate::profile::{ParseOptions, Profile};
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache, remote_include};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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
    let mut view = super::control::loaded_section_view(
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
    let mut view = super::control::source_document_view(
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
    Ok(
        serde_json::json!({ "kind": "cached", "profile_path": cached.root,
        "revision": null, "binding": cached.binding, "section": section,
        "names": crate::profile::profile_named_section_names(&cached.loaded.profile, section).map_err(anyhow::Error::msg)? }),
    )
}

fn empty_profile() -> Profile {
    Profile {
        path: None,
        meta: Vec::new(),
        sections: Vec::new(),
        expanded_includes: Vec::new(),
    }
}

fn validate_editor_section(section: &str, arg: Option<&str>) -> Result<()> {
    crate::profile::profile_section_view_source(&empty_profile(), section, arg, None)
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

struct CachedSources {
    root: PathBuf,
    loaded: remote_include::ProfileWithDocuments,
    binding: String,
    lease: CacheRead,
}

async fn load_cached_sources(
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
    ensure!(
        expected_binding.is_none_or(|expected| expected == binding),
        "Cached configuration sources changed; reload the sources"
    );
    Ok(CachedSources {
        root,
        loaded: first,
        binding,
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
        path, options, cache_root, true, false, policy, installed_dir, None, true,
    )
    .await
    // Parser and loader contexts can contain source URLs or raw declarations.
    // This private editor error must be safe for native UI presentation.
    .map_err(|_| anyhow::anyhow!("Cached configuration sources are unavailable or invalid; update the resources and retry"))
}

fn input_fingerprints(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<BTreeMap<PathBuf, String>> {
    input_fingerprints_with_resources(profile, root, cache_root, installed_dir, BTreeSet::new())
}

fn input_fingerprints_with_resources(
    profile: &Profile,
    root: &Path,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    additional_resources: BTreeSet<String>,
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
    let mut discovery = crate::profile::parse_file(root, &ParseOptions::default())?;
    if let Some(dir) = installed_dir {
        let catalog = super::modules::ModuleCatalog::at(dir);
        catalog.merge_enabled_into_profile(&mut discovery)?;
        catalog.merge_enabled_local_into_profile(&mut discovery, root)?;
    }
    paths.extend(
        crate::profile::resolve_profile_module_sources(
            &discovery,
            root,
            &ParseOptions::default(),
            installed_dir,
        )?
        .into_iter()
        .map(|source| source.path),
    );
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
            Ok((path, fingerprint_bytes(&physical, &bytes)?))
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
    for section in profile.sections_named("Ruleset") {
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
        let fingerprint = match remote_cache::read_bounded_bytes(&path, 8 * 1024 * 1024, true) {
            Ok(bytes) => {
                total = total
                    .checked_add(bytes.len())
                    .context("Cached source size overflow")?;
                ensure!(
                    total <= 64 * 1024 * 1024,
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
                fingerprint_bytes(&path, &bytes)?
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
    request: &super::LocalRuleResourceSnapshotRequest,
) -> Result<super::LocalRuleResourceSnapshotDocument> {
    use super::domain_set_editor::{bound_local_remote_reference, follow_snapshot_rule_resource};
    let mut navigation = request.navigation.clone();
    navigation.declaration.installed_dir = installed_dir.map(Path::to_path_buf);
    let request = super::LocalRuleResourceSnapshotRequest {
        navigation,
        selections: request.selections.clone(),
    };
    let local = bound_local_remote_reference(&request)?;
    let path = &request.navigation.declaration.path;
    let cached = load_cached_sources(path, cache_root, installed_dir, None).await?;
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
    let current = bound_local_remote_reference(&request)?;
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
    Ok(super::LocalRuleResourceSnapshotDocument {
        document,
        binding,
        local_selections: local.local_selections,
    })
}

fn fingerprint_bytes(path: &Path, bytes: &[u8]) -> Result<String> {
    let canonical = path.canonicalize()?;
    let metadata = std::fs::metadata(path)?;
    let mut digest = Sha256::new();
    digest.update(canonical.as_os_str().as_encoded_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        digest.update(metadata.dev().to_le_bytes());
        digest.update(metadata.ino().to_le_bytes());
    }
    #[cfg(not(unix))]
    let _ = metadata;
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
        fs::write(modules.join("Feature.sgmodule"), "[Ruleset ModuleSet]\nDOMAIN,module.example.test\n[WireGuard Tunnel]\nprivate-key = mock-secret\n").unwrap();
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
        assert_eq!(result["names"], serde_json::json!(["Root", "ModuleSet"]));
        assert_eq!(result["kind"], "cached");
        assert!(result["revision"].is_null());
        assert!(!result.to_string().contains("mock-secret"));
        assert!(!result.to_string().contains("module.example.test"));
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
        let catalog = super::super::modules::ModuleCatalog::at(&modules);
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
