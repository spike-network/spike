//! Resource loading and expansion validation before rule compilation.

use crate::profile::{
    ExpandOptions, ExpandReport, Profile, Severity, collect_remote_rulesets, expand_profile_rules,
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
) -> Result<(ExpandReport, HashMap<String, String>, usize)> {
    let resources = collect_remote_rulesets(profile, update_interval);
    let mut remote_texts = HashMap::new();
    let mut load_errors = Vec::new();
    let mut loaded = 0usize;
    let loads = stream::iter(resources.into_iter().map(|resource| {
        let base_dir = &base_dir;
        let remote_opts = &remote_opts;
        async move {
            let url = resource.url;
            let safe_url = remote_cache::redact_remote_url(&url);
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
    .buffered(REMOTE_RULESET_LOAD_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;
    for (url, safe_url, result) in loads {
        match result {
            Ok((text, path)) => {
                info!(url = %safe_url, path = %path.display(), "ruleset loaded");
                remote_texts.insert(url, text);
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

    let loaded_urls: std::collections::HashSet<String> = remote_texts.keys().cloned().collect();
    let report = expand_profile_rules(
        profile,
        &ExpandOptions {
            base_dir,
            expand_local: true,
            max_depth: 16,
            remote_texts: remote_texts.clone(),
            ..Default::default()
        },
    );

    let missing_remote: Vec<String> = report
        .remote_refs
        .iter()
        .map(String::as_str)
        .filter(|url| !loaded_urls.contains(*url))
        .map(remote_cache::redact_remote_url)
        .collect();
    if !missing_remote.is_empty() {
        bail!(
            "ruleset expansion referenced {} unfetched remote source(s): {}",
            missing_remote.len(),
            missing_remote.join(", ")
        );
    }

    let remote_redactions: Vec<(String, String)> = report
        .remote_refs
        .iter()
        .map(|url| (url.clone(), remote_cache::redact_remote_url(url)))
        .collect();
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
            let mut message = diagnostic.message.clone();
            for (raw, redacted) in &remote_redactions {
                message = message.replace(raw, redacted);
            }
            format!("{location}{message}")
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

    Ok((report, remote_texts, loaded))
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
