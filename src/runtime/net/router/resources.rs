//! Resource loading and expansion validation before rule compilation.

use super::LoadedRulesetSources;
use crate::profile::{
    Entry, ExpandOptions, ExpandReport, GeoSiteDatabase, Profile, Severity, expand_profile_rules,
    expand_set_reference_from_entry, host_set_reference, merge_remote_ruleset,
};
use crate::runtime::provider::refresh::{
    ProviderRefreshProgress, bounded_provider_refresh_item_error, provider_id,
};
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use crate::runtime::user_error::{UserError, codes};
use crate::runtime::{ControlProviderRefreshItem, ControlProviderRefreshItemStatus};
use anyhow::{Result, bail};
use futures_util::stream::{self, StreamExt};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use tracing::{info, warn};

const REMOTE_RULESET_LOAD_CONCURRENCY: usize = 8;
const MAX_REMOTE_RULESET_DOCUMENTS: usize = 128;
const MAX_REMOTE_RULESET_BYTES: usize = crate::profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES;

fn check_editor_sources(
    local: &HashMap<PathBuf, std::sync::Arc<str>>,
    remote: &HashMap<String, String>,
) -> Result<()> {
    check_editor_sources_with_limit(local, remote, MAX_REMOTE_RULESET_BYTES)
}

fn check_editor_sources_with_limit(
    local: &HashMap<PathBuf, std::sync::Arc<str>>,
    remote: &HashMap<String, String>,
    max_bytes: usize,
) -> Result<()> {
    anyhow::ensure!(
        local.len().saturating_add(remote.len()) <= 512,
        "Editor rule sources exceed the document limit"
    );
    let bytes = local
        .values()
        .map(|text| text.len())
        .chain(remote.values().map(String::len))
        .fold(0usize, usize::saturating_add);
    anyhow::ensure!(
        bytes <= max_bytes,
        "Editor rule sources exceed the size limit"
    );
    Ok(())
}

fn expand_resources(
    profile: &Profile,
    options: &ExpandOptions,
    editor: bool,
) -> Result<ExpandReport> {
    let mut report = expand_profile_rules(profile, options);
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let name = match entry {
                Entry::Named { name, .. } | Entry::KeyValue { key: name, .. } => name,
                _ => continue,
            };
            let Some((kind, reference)) = host_set_reference(name) else {
                continue;
            };
            let host = expand_set_reference_from_entry(profile, kind, reference, entry, options);
            for (path, text) in host.loaded_local_texts {
                if editor && let Some(previous) = report.loaded_local_texts.get(&path) {
                    anyhow::ensure!(
                        previous.as_ref() == text.as_ref(),
                        "Editor rule sources changed; reload the sources"
                    );
                }
                report.loaded_local_texts.insert(path, text);
            }
            if editor {
                check_editor_sources(&report.loaded_local_texts, &options.remote_texts)?;
            }
            report.diagnostics.extend(host.diagnostics);
            report.failed_sources.extend(host.failed_sources);
            report.remote_refs.extend(host.remote_refs);
            report.geosite_sources.extend(host.geosite_sources);
            for (source, types) in host.source_types {
                report.source_types.entry(source).or_default().extend(types);
            }
            for (source, references) in host.source_references {
                report
                    .source_references
                    .entry(source)
                    .or_default()
                    .extend(references);
            }
            for resource in host.remote_rulesets {
                merge_remote_ruleset(
                    &mut report.remote_rulesets,
                    &resource.url,
                    resource.update_interval,
                );
            }
        }
    }
    if editor {
        check_editor_sources(&report.loaded_local_texts, &options.remote_texts)?;
    }
    Ok(report)
}

/// The synchronous construction path retains its existing permissive expansion.
#[cfg(any(test, feature = "test-support", feature = "bench-internals"))]
pub(super) fn expand_local(profile: &Profile, base_dir: PathBuf) -> ExpandReport {
    expand_profile_rules(
        profile,
        &ExpandOptions {
            base_dir,
            expand_local: true,
            max_depth: 16,
            remote_texts: HashMap::new(),
            ..Default::default()
        },
    )
}

pub(super) async fn load(
    profile: &Profile,
    base_dir: PathBuf,
    remote_opts: RemoteCacheOptions,
    update_interval: Duration,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
    progress: Option<&ProviderRefreshProgress>,
) -> Result<(ExpandReport, LoadedRulesetSources, usize)> {
    load_inner(
        profile,
        base_dir,
        remote_opts,
        update_interval,
        fetch_policy,
        progress,
        false,
    )
    .await
}

pub(super) async fn load_editor(
    profile: &Profile,
    base_dir: PathBuf,
    remote_opts: RemoteCacheOptions,
    update_interval: Duration,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
) -> Result<(ExpandReport, LoadedRulesetSources, usize)> {
    load_inner(
        profile,
        base_dir,
        remote_opts,
        update_interval,
        fetch_policy,
        None,
        true,
    )
    .await
}

async fn load_inner(
    profile: &Profile,
    base_dir: PathBuf,
    remote_opts: RemoteCacheOptions,
    update_interval: Duration,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
    progress: Option<&ProviderRefreshProgress>,
    editor: bool,
) -> Result<(ExpandReport, LoadedRulesetSources, usize)> {
    let mut options = ExpandOptions {
        base_dir: base_dir.clone(),
        remote_update_interval: update_interval,
        retain_local_texts: editor,
        ..Default::default()
    };
    let mut load_errors = Vec::new();
    let mut loaded = 0usize;
    let mut total_bytes = 0usize;
    // Expansion discovers references using the same named/local precedence and
    // depth checks as compilation. Each wave fetches only new dependencies.
    let report = loop {
        let report = expand_resources(profile, &options, editor)?;
        if editor {
            for (path, text) in &report.loaded_local_texts {
                options.local_texts.insert(path.clone(), text.to_string());
            }
        }
        if report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
        {
            break report;
        }
        ensure_geosite_sources_are_not_rule_sets(&report)?;
        let pending: Vec<_> = report
            .remote_rulesets
            .iter()
            .filter(|resource| {
                !options.remote_texts.contains_key(&resource.url)
                    && !report.geosite_sources.contains(&resource.url)
            })
            .cloned()
            .collect();
        let pending_geosite: Vec<_> = report
            .geosite_sources
            .iter()
            .filter(|source| !options.geosite.contains_key(*source))
            .map(|source| {
                let interval = report
                    .remote_rulesets
                    .iter()
                    .find(|resource| resource.url == *source)
                    .and_then(|resource| resource.update_interval);
                (source.clone(), interval)
            })
            .collect();
        if pending.is_empty() && pending_geosite.is_empty() {
            break report;
        }
        if options.remote_texts.len().saturating_add(pending.len()) > MAX_REMOTE_RULESET_DOCUMENTS {
            bail!("remote ruleset document limit exceeded ({MAX_REMOTE_RULESET_DOCUMENTS})");
        }
        let mut loads = stream::iter(pending.into_iter().map(|resource| {
            let base_dir = &base_dir;
            let remote_opts = &remote_opts;
            async move {
                let url = resource.url;
                let safe_url = remote_cache::display_remote_resource(&url);
                let result = remote_cache::load_text_with_policy(
                    &url,
                    base_dir,
                    "ruleset",
                    "ruleset",
                    resource.update_interval.unwrap_or(Duration::MAX),
                    remote_opts,
                    fetch_policy,
                )
                .await;
                if let Some(progress) = progress {
                    progress(ruleset_progress_item(
                        &url,
                        &safe_url,
                        result.as_ref().err(),
                    ));
                }
                (url, safe_url, result)
            }
        }))
        .buffer_unordered(REMOTE_RULESET_LOAD_CONCURRENCY);
        while let Some((url, safe_url, result)) = loads.next().await {
            match result {
                Ok((text, path)) => {
                    info!(url = %safe_url, path = %path.display(), "ruleset loaded");
                    total_bytes = total_bytes.saturating_add(text.len());
                    if total_bytes > MAX_REMOTE_RULESET_BYTES {
                        bail!(
                            "remote ruleset source byte limit exceeded ({MAX_REMOTE_RULESET_BYTES})"
                        );
                    }
                    options.remote_texts.insert(url, text);
                    loaded += 1;
                }
                Err(e) => {
                    tracing::error!(url = %safe_url, error = %e, "ruleset load failed");
                    load_errors.push(format!("{safe_url}: {e:#}"));
                }
            }
        }
        for (source, interval) in pending_geosite {
            let safe_source = remote_cache::display_remote_resource(&source);
            let result = remote_cache::load_bytes_with_policy(
                &source,
                &base_dir,
                "ruleset",
                "ruleset",
                interval.unwrap_or(Duration::MAX),
                &remote_opts,
                fetch_policy,
            )
            .await
            .and_then(|(bytes, path)| {
                let database = GeoSiteDatabase::decode(bytes)
                    .map_err(|error| anyhow::anyhow!("invalid GEOSITE database: {error}"))?;
                Ok((database, path))
            });
            let remote = remote_cache::looks_like_url(&source);
            if remote && let Some(progress) = progress {
                progress(ruleset_progress_item(
                    &source,
                    &safe_source,
                    result.as_ref().err(),
                ));
            }
            match result {
                Ok((database, path)) => {
                    info!(
                        url = %safe_source,
                        path = %path.display(),
                        categories = database.category_count(),
                        "GEOSITE database loaded"
                    );
                    total_bytes = total_bytes.saturating_add(database.bytes().len());
                    if total_bytes > MAX_REMOTE_RULESET_BYTES {
                        bail!(
                            "remote ruleset source byte limit exceeded ({MAX_REMOTE_RULESET_BYTES})"
                        );
                    }
                    options.geosite.insert(source, database);
                    loaded += usize::from(remote);
                }
                Err(e) => {
                    tracing::error!(url = %safe_source, error = %e, "GEOSITE database load failed");
                    load_errors.push(format!("{safe_source}: {e:#}"));
                }
            }
        }
        if !load_errors.is_empty() {
            return Err(UserError::new(&codes::PROFILE_RULESET_LOAD_FAILED)
                .arg("count", load_errors.len())
                .with_source(load_errors.join("; "))
                .into());
        }
    };

    if let Some(generation) = &fetch_policy.cache_generation {
        for source in report.source_references.keys() {
            let error = report
                .failed_sources
                .contains(source)
                .then(|| "External ruleset could not be loaded or expanded.".to_owned());
            if error.is_some() || !remote_cache::looks_like_url(source) {
                generation.record_provider_load("ruleset", source, error);
            }
        }
    }

    let missing_remote: Vec<String> = report
        .remote_refs
        .iter()
        .map(String::as_str)
        .filter(|url| !options.remote_texts.contains_key(*url))
        .map(remote_cache::display_remote_resource)
        .collect();
    if !missing_remote.is_empty() {
        return Err(UserError::new(&codes::PROFILE_RULESET_UNFETCHED)
            .arg("count", missing_remote.len())
            .with_source(missing_remote.join(", "))
            .into());
    }

    let expansion_errors: Vec<String> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| {
            let location = match (&diagnostic.file, diagnostic.line) {
                (Some(file), Some(line)) => format!("{}:{line}: ", file.display()),
                (Some(file), None) => format!("{}: ", file.display()),
                (None, Some(line)) => format!("line {line}: "),
                (None, None) => String::new(),
            };
            format!("{location}{}", diagnostic.message)
        })
        .collect();
    if !expansion_errors.is_empty() {
        return Err(UserError::new(&codes::PROFILE_RULESET_INVALID)
            .arg("count", expansion_errors.len())
            .with_source(expansion_errors.join("; "))
            .into());
    }

    let pre_matching_errors: Vec<String> = report
        .rules
        .iter()
        .flat_map(|expanded| {
            crate::profile::validate_expanded_pre_matching_rule(
                &expanded.rule,
                expanded.line,
                expanded.file.clone(),
            )
        })
        .map(|diagnostic| diagnostic.message)
        .collect();
    if !pre_matching_errors.is_empty() {
        bail!(
            "invalid expanded pre-matching rules: {}",
            pre_matching_errors.join("; ")
        );
    }

    if !editor {
        log_left_out_items(&report);
    }

    let sources = LoadedRulesetSources {
        texts: options.remote_texts,
        resources: report.remote_rulesets.clone(),
        source_references: report.source_references.clone(),
        local_texts: report.loaded_local_texts.clone(),
        geosite: options.geosite,
    };
    Ok((report, sources, loaded))
}

fn ruleset_progress_item(
    url: &str,
    safe_url: &str,
    error: Option<&anyhow::Error>,
) -> ControlProviderRefreshItem {
    ControlProviderRefreshItem {
        joined: false,
        provider_id: provider_id("ruleset", "", url),
        status: if error.is_none() {
            ControlProviderRefreshItemStatus::Succeeded
        } else {
            ControlProviderRefreshItemStatus::Failed
        },
        error: error
            .map(|error| bounded_provider_refresh_item_error(format!("{safe_url}: {error:#}"))),
        error_code: error.and_then(crate::runtime::user_error::status_error_code),
    }
}

/// A database is binary and cannot also be read as a rule set.
fn ensure_geosite_sources_are_not_rule_sets(report: &ExpandReport) -> Result<()> {
    for source in &report.geosite_sources {
        let Some(types) = report.source_types.get(source) else {
            continue;
        };
        if let Some(other) = types.iter().find(|rtype| *rtype != "GEOSITE") {
            bail!(
                "{} is the geosite-url database and cannot also be a {other} source",
                remote_cache::display_remote_resource(source)
            );
        }
    }
    Ok(())
}

/// Left-out rule set items logged one by one; the rest are counted.
const MAX_LOGGED_LEFT_OUT_ITEMS: usize = 16;

/// Logs the rule set items expansion left out, once each though a set may be
/// referenced more than once.
fn log_left_out_items(report: &ExpandReport) {
    let mut seen = HashSet::new();
    for diagnostic in &report.diagnostics {
        if diagnostic.severity != Severity::Warning || !seen.insert(diagnostic.message.as_str()) {
            continue;
        }
        if seen.len() <= MAX_LOGGED_LEFT_OUT_ITEMS {
            warn!("{}", diagnostic.message);
        }
    }
    if let Some(more) = seen.len().checked_sub(MAX_LOGGED_LEFT_OUT_ITEMS)
        && more > 0
    {
        warn!(
            more,
            "more left-out rule set items are not logged; check the profile to list them all"
        );
    }
}

pub(super) fn collect_scripts(profile: &Profile) -> HashMap<String, String> {
    use crate::profile::Entry;
    let mut map = HashMap::new();
    for section in profile.sections.iter().filter(|s| {
        s.name.eq_ignore_ascii_case("Script") || s.name.eq_ignore_ascii_case("Scripting")
    }) {
        for entry in &section.entries {
            if let Entry::Named { name, body, .. } = entry {
                // body may be `type=http-request,script-path=...` or inline
                map.insert(name.clone(), body.clone());
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-rule-binding-{:032x}",
                rand::random::<u128>()
            ));
            crate::runtime::directories::ensure_private_directory(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[tokio::test]
    async fn editor_rule_loading_bounds_combined_host_sources_without_changing_normal_loading() {
        let fixture = Fixture::new();
        let mut declarations = String::from("[Host]\n");
        for index in 0..513 {
            let name = format!("Host{index}.list");
            std::fs::write(fixture.0.join(&name), "host.example.test\n").unwrap();
            declarations.push_str(&format!("DOMAIN-SET:{name} = 192.0.2.5\n"));
        }
        let profile = crate::profile::parse_str(&declarations, &Default::default()).unwrap();
        let options = RemoteCacheOptions {
            cache_dir: fixture.0.join("cache"),
            cache_only: true,
            cache_writes: false,
            ..Default::default()
        };
        let policy = remote_cache::RemoteFetchPolicy::default();
        assert!(
            load_editor(
                &profile,
                fixture.0.clone(),
                options.clone(),
                Duration::MAX,
                &policy
            )
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("document limit")
        );
        let (_, sources, _) = load(
            &profile,
            fixture.0.clone(),
            options.clone(),
            Duration::MAX,
            &policy,
            None,
        )
        .await
        .unwrap();
        assert!(sources.local_texts.is_empty());
        drop(sources);
        let content = " ".repeat(8 * 1024 * 1024);
        let mut declarations = String::from("[Host]\n");
        for index in 0..9 {
            let name = format!("Large{index}.list");
            std::fs::write(fixture.0.join(&name), &content).unwrap();
            declarations.push_str(&format!("DOMAIN-SET:{name} = 192.0.2.5\n"));
        }
        let profile = crate::profile::parse_str(&declarations, &Default::default()).unwrap();
        load_editor(&profile, fixture.0.clone(), options, Duration::MAX, &policy)
            .await
            .unwrap();
        assert!(
            check_editor_sources_with_limit(
                &HashMap::new(),
                &HashMap::from([("mock-source".into(), "abc".into())]),
                2
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read(fixture.0.join("Large0.list")).unwrap(),
            content.as_bytes()
        );
        assert!(!fixture.0.join("cache").exists());
    }
}
