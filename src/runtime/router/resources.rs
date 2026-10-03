//! Resource loading and expansion validation before rule compilation.

use super::LoadedRulesetSources;
use crate::profile::{
    Entry, ExpandOptions, ExpandReport, Profile, Severity, expand_profile_rules,
    expand_set_reference, host_set_reference, merge_remote_ruleset,
};
use crate::runtime::provider::refresh::{
    ProviderRefreshProgress, bounded_provider_refresh_item_error, provider_id,
};
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use crate::runtime::{ControlProviderRefreshItem, ControlProviderRefreshItemStatus};
use anyhow::{Result, bail};
use futures_util::stream::{self, StreamExt};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;

const REMOTE_RULESET_LOAD_CONCURRENCY: usize = 8;
const MAX_REMOTE_RULESET_DOCUMENTS: usize = 128;
const MAX_REMOTE_RULESET_BYTES: usize = 64 * 1024 * 1024;

fn expand_resources(profile: &Profile, options: &ExpandOptions) -> ExpandReport {
    let mut report = expand_profile_rules(profile, options);
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let (name, line, file) = match entry {
                Entry::Named {
                    name, line, file, ..
                }
                | Entry::KeyValue {
                    key: name,
                    line,
                    file,
                    ..
                } => (name, *line, file.as_deref()),
                _ => continue,
            };
            let Some((kind, reference)) = host_set_reference(name) else {
                continue;
            };
            let host = expand_set_reference(profile, kind, reference, line, file, options);
            report.diagnostics.extend(host.diagnostics);
            report.remote_refs.extend(host.remote_refs);
            for resource in host.remote_rulesets {
                merge_remote_ruleset(
                    &mut report.remote_rulesets,
                    &resource.url,
                    resource.update_interval,
                );
            }
        }
    }
    report
}

/// The synchronous construction path retains its existing permissive expansion.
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
    let mut options = ExpandOptions {
        base_dir: base_dir.clone(),
        remote_update_interval: update_interval,
        ..Default::default()
    };
    let mut load_errors = Vec::new();
    let mut loaded = 0usize;
    let mut total_bytes = 0usize;
    // Expansion discovers references using the same named/local precedence and
    // depth checks as compilation. Each wave fetches only new dependencies.
    let report = loop {
        let report = expand_resources(profile, &options);
        if report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
        {
            break report;
        }
        let pending: Vec<_> = report
            .remote_rulesets
            .iter()
            .filter(|resource| !options.remote_texts.contains_key(&resource.url))
            .cloned()
            .collect();
        if pending.is_empty() {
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
                    progress(ControlProviderRefreshItem {
                        provider_id: provider_id("ruleset", "", &url),
                        status: if result.is_ok() {
                            ControlProviderRefreshItemStatus::Succeeded
                        } else {
                            ControlProviderRefreshItemStatus::Failed
                        },
                        error: result.as_ref().err().map(|error| {
                            bounded_provider_refresh_item_error(format!("{safe_url}: {error:#}"))
                        }),
                    });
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
        if !load_errors.is_empty() {
            bail!(
                "failed to load {} remote ruleset(s): {}",
                load_errors.len(),
                load_errors.join("; ")
            );
        }
    };

    let missing_remote: Vec<String> = report
        .remote_refs
        .iter()
        .map(String::as_str)
        .filter(|url| !options.remote_texts.contains_key(*url))
        .map(remote_cache::display_remote_resource)
        .collect();
    if !missing_remote.is_empty() {
        bail!(
            "ruleset expansion referenced {} unfetched remote source(s): {}",
            missing_remote.len(),
            missing_remote.join(", ")
        );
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
        bail!(
            "ruleset expansion failed with {} error(s): {}",
            expansion_errors.len(),
            expansion_errors.join("; ")
        );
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

    let sources = LoadedRulesetSources {
        texts: options.remote_texts,
        resources: report.remote_rulesets.clone(),
    };
    Ok((report, sources, loaded))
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
