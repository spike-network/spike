//! Async loading for remote `#!include` documents.

use crate::profile::{
    Entry, ParseOptions, Profile, RemoteIncludeDocument, parse_file,
    parse_file_with_remote_includes, parse_str, resolve_remote_include_url,
};
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

const REMOTE_INCLUDE_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_REMOTE_INCLUDE_DOCUMENTS: usize = 128;
const MAX_REMOTE_INCLUDE_TOTAL_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug)]
struct PendingInclude {
    url: String,
    depth: usize,
    ancestors: Vec<String>,
    section: IncludeSection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IncludeSection {
    name: String,
    arg: Option<String>,
}

#[derive(Debug)]
struct IncludeReference {
    path: String,
    section: IncludeSection,
}

#[derive(Debug)]
struct LoadedDocument {
    document: RemoteIncludeDocument,
    discovery: Profile,
}

/// Parse a Profile and expand local plus safely fetched remote includes.
pub async fn load_profile(path: &Path, options: &ParseOptions) -> Result<Profile> {
    load_profile_with_cache(path, options, &remote_cache::default_cache_root()).await
}

/// Parse a Profile using an explicit application cache root for remote includes.
pub async fn load_profile_with_cache(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
) -> Result<Profile> {
    let fetch_policy = remote_cache::RemoteFetchPolicy::default();
    load_profile_with_cache_mode(path, options, cache_root, false, true, &fetch_policy).await
}

/// Parse a Profile with explicit remote read and cache-mutation policy.
pub(crate) async fn load_profile_with_cache_mode(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
    cache_only: bool,
    cache_writes: bool,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
) -> Result<Profile> {
    let discovered =
        parse_file(path, options).with_context(|| format!("parse {}", path.display()))?;
    if !options.expand_includes {
        return Ok(discovered);
    }

    let mut pending = Vec::new();
    for include in include_references(&discovered)
        .into_iter()
        .filter(|include| remote_cache::looks_like_url(&include.path))
    {
        let url = resolve_remote_include_url(None, &include.path)
            .map_err(|error| anyhow::anyhow!("invalid remote include: {error}"))?;
        pending.push(PendingInclude {
            url,
            depth: 1,
            ancestors: Vec::new(),
            section: include.section,
        });
    }
    if pending.is_empty() {
        return Ok(discovered);
    }

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let remote_options = RemoteCacheOptions {
        cache_dir: cache_root.to_path_buf(),
        cache_only,
        cache_writes,
        ..Default::default()
    };
    let mut loaded = HashMap::<String, LoadedDocument>::new();
    let mut processed = HashSet::<(String, IncludeSection)>::new();
    let mut total_bytes = 0_usize;

    while let Some(next) = pending.pop() {
        if next.depth > options.max_include_depth {
            bail!(
                "remote include depth exceeded (max {}) at {}",
                options.max_include_depth,
                display_url(&next.url)
            );
        }
        if next.ancestors.iter().any(|ancestor| ancestor == &next.url) {
            let mut chain: Vec<_> = next.ancestors.iter().map(|url| display_url(url)).collect();
            chain.push(display_url(&next.url));
            bail!("cyclic remote include: {}", chain.join(" -> "));
        }
        if processed.contains(&(next.url.clone(), next.section.clone())) {
            continue;
        }
        if !loaded.contains_key(&next.url) {
            if loaded.len() >= MAX_REMOTE_INCLUDE_DOCUMENTS {
                bail!("remote include document limit exceeded ({MAX_REMOTE_INCLUDE_DOCUMENTS})");
            }

            let (text, cache_path) = remote_cache::load_text_with_policy(
                &next.url,
                base_dir,
                "include",
                "include",
                REMOTE_INCLUDE_UPDATE_INTERVAL,
                &remote_options,
                fetch_policy,
            )
            .await
            .with_context(|| format!("load remote include {}", display_url(&next.url)))?;
            total_bytes = total_bytes
                .checked_add(text.len())
                .context("remote include total size overflow")?;
            if total_bytes > MAX_REMOTE_INCLUDE_TOTAL_BYTES {
                bail!(
                    "remote include documents exceed {} bytes in total",
                    MAX_REMOTE_INCLUDE_TOTAL_BYTES
                );
            }

            let discovery = parse_str(
                &text,
                &ParseOptions {
                    expand_includes: false,
                    keep_comments: options.keep_comments,
                    max_include_depth: options.max_include_depth,
                    ..Default::default()
                },
            )
            .map_err(|error| {
                if cache_writes {
                    remote_cache::discard_cache_file(&cache_path);
                }
                anyhow::anyhow!(
                    "parse remote include {}: {}",
                    display_url(&next.url),
                    remote_parse_error_kind(&error)
                )
            })?;
            loaded.insert(
                next.url.clone(),
                LoadedDocument {
                    document: RemoteIncludeDocument {
                        source: PathBuf::from(display_url(&next.url)),
                        text,
                    },
                    discovery,
                },
            );
        }
        processed.insert((next.url.clone(), next.section.clone()));

        let mut ancestors = next.ancestors;
        ancestors.push(next.url.clone());
        let nested = include_references(&loaded[&next.url].discovery)
            .into_iter()
            .filter(|include| include.section == next.section);
        for include in nested {
            let url =
                resolve_remote_include_url(Some(&next.url), &include.path).map_err(|error| {
                    anyhow::anyhow!(
                        "invalid nested remote include in {}: {error}",
                        display_url(&next.url)
                    )
                })?;
            pending.push(PendingInclude {
                url,
                depth: next.depth + 1,
                ancestors: ancestors.clone(),
                section: next.section.clone(),
            });
        }
    }

    let documents = loaded
        .into_iter()
        .map(|(url, loaded)| (url, loaded.document))
        .collect();
    parse_file_with_remote_includes(path, options, documents)
        .with_context(|| format!("parse expanded profile {}", path.display()))
}

fn include_references(profile: &Profile) -> Vec<IncludeReference> {
    profile
        .sections
        .iter()
        .flat_map(|section| {
            section.entries.iter().filter_map(move |entry| match entry {
                Entry::Include { paths, .. } => Some(paths.iter().map(|path| IncludeReference {
                    path: path.clone(),
                    section: IncludeSection {
                        name: section.name.to_ascii_lowercase(),
                        arg: section.arg.clone(),
                    },
                })),
                _ => None,
            })
        })
        .flatten()
        .collect()
}

fn display_url(url: &str) -> String {
    remote_cache::redact_remote_url(url)
}

fn remote_parse_error_kind(error: &crate::profile::ParseError) -> &'static str {
    match error {
        crate::profile::ParseError::At { .. } => "invalid profile syntax",
        crate::profile::ParseError::Message(_) => "invalid profile",
        crate::profile::ParseError::Io(_) => "input/output error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn only_include_entries_are_discovered() {
        let profile = parse_str(
            "[Proxy]\n#!include https://example.test/proxies.conf\n\
             URL = http, example.test, 80\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            include_references(&profile)
                .into_iter()
                .map(|include| include.path)
                .collect::<Vec<_>>(),
            ["https://example.test/proxies.conf"]
        );
    }

    #[test]
    fn nested_paths_resolve_against_remote_parent() {
        assert_eq!(
            resolve_remote_include_url(
                Some("https://example.test/config/root.conf"),
                "../shared/proxies.conf"
            )
            .unwrap(),
            "https://example.test/shared/proxies.conf"
        );
    }

    #[tokio::test]
    async fn cache_only_preview_never_discards_an_invalid_cache_entry() {
        let root = std::env::temp_dir().join(format!(
            "spike-remote-include-preview-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let profile = root.join("profile.conf");
        let cache = root.join("cache");
        let url = "http://127.0.0.1:9/private?token=secret";
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            &profile,
            format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,DIRECT\n"),
        )
        .unwrap();
        let cache_file = remote_cache::cache_file(&cache, "include", url);
        std::fs::create_dir_all(cache_file.parent().unwrap()).unwrap();
        std::fs::write(&cache_file, "[Proxy\n").unwrap();

        let error = load_profile_with_cache_mode(
            &profile,
            &ParseOptions {
                expand_includes: true,
                ..Default::default()
            },
            &cache,
            true,
            false,
            &remote_cache::RemoteFetchPolicy::default(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("parse remote include"));
        assert_eq!(std::fs::read_to_string(&cache_file).unwrap(), "[Proxy\n");
        std::fs::remove_dir_all(root).unwrap();
    }
}
