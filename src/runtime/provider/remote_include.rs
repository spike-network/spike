//! Async loading for remote `#!include` documents.

use crate::profile::{
    Entry, ParseOptions, Profile, RemoteIncludeDocument, apply_profile_modules_with_sources,
    parse_file, parse_file_with_remote_includes, parse_str, resolve_remote_include_url,
};
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use anyhow::{Context, Result, bail};
use futures_util::stream::{self, StreamExt};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const REMOTE_INCLUDE_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_REMOTE_INCLUDE_DOCUMENTS: usize = 128;
const MAX_REMOTE_INCLUDE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const REMOTE_INCLUDE_LOAD_CONCURRENCY: usize = 8;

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

impl IncludeSection {
    fn matches(&self, other: &Self) -> bool {
        self.name == other.name
            && (self.arg == other.arg
                || (self.arg.as_deref() == Some("*")
                    && matches!(self.name.as_str(), "ruleset" | "wireguard" | "tailscale")
                    && other.arg.as_deref().is_some_and(|name| !name.is_empty())))
    }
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

#[derive(Clone, PartialEq, Eq)]
pub struct RetainedRemoteDocument {
    pub text: Arc<str>,
    sections: Vec<(String, Option<String>)>,
}

impl RetainedRemoteDocument {
    pub fn contains_section(&self, section: &str, arg: Option<&str>) -> bool {
        self.sections.iter().any(|(name, argument)| {
            IncludeSection {
                name: name.to_ascii_lowercase(),
                arg: argument.clone(),
            }
            .matches(&IncludeSection {
                name: section.to_ascii_lowercase(),
                arg: arg.map(str::to_owned),
            })
        })
    }
}

pub type RemoteProfileDocuments = BTreeMap<String, RetainedRemoteDocument>;

#[derive(Clone)]
pub struct RemoteIncludeResource {
    pub url: String,
    pub(crate) update_interval: Duration,
}

#[derive(Clone)]
pub struct ProfileWithDocuments {
    pub profile: Profile,
    pub remote_documents: RemoteProfileDocuments,
    pub remote_resources: Vec<RemoteIncludeResource>,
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
    load_profile_with_modules(path, options, cache_root, None).await
}

/// Parse a Profile and apply any modules installed under `installed_dir`.
pub async fn load_profile_with_modules(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<Profile> {
    let fetch_policy = remote_cache::RemoteFetchPolicy::default();
    load_profile_with_cache_mode(
        path,
        options,
        cache_root,
        false,
        true,
        &fetch_policy,
        installed_dir,
    )
    .await
}

/// Parse a Profile with explicit remote read and cache-mutation policy.
pub(crate) async fn load_profile_with_cache_mode(
    path: &Path,
    options: &ParseOptions,
    cache_root: &Path,
    cache_only: bool,
    cache_writes: bool,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
    installed_dir: Option<&Path>,
) -> Result<Profile> {
    let load = RemoteLoadOptions {
        cache_only,
        cache_writes,
        installed_dir,
        allow_stale_on_error: true,
        ..RemoteLoadOptions::new(cache_root, fetch_policy)
    };
    Ok(load_profile_documents(path, options, load).await?.profile)
}

/// Remote cache, module, and retention policy for one Profile load.
#[derive(Clone, Copy)]
pub struct RemoteLoadOptions<'a> {
    pub cache_root: &'a Path,
    pub cache_only: bool,
    pub cache_writes: bool,
    pub fetch_policy: &'a remote_cache::RemoteFetchPolicy,
    pub installed_dir: Option<&'a Path>,
    pub source_overrides: Option<&'a crate::profile::ModuleSourceOverrides>,
    pub retain_documents: bool,
    pub force_refresh: bool,
    pub allow_stale_on_error: bool,
}

impl<'a> RemoteLoadOptions<'a> {
    /// Network-enabled, cache-writing load without modules or retained documents.
    pub fn new(cache_root: &'a Path, fetch_policy: &'a remote_cache::RemoteFetchPolicy) -> Self {
        Self {
            cache_root,
            cache_only: false,
            cache_writes: true,
            fetch_policy,
            installed_dir: None,
            source_overrides: None,
            retain_documents: false,
            force_refresh: false,
            allow_stale_on_error: false,
        }
    }
}

pub async fn load_profile_documents(
    path: &Path,
    options: &ParseOptions,
    load: RemoteLoadOptions<'_>,
) -> Result<ProfileWithDocuments> {
    let RemoteLoadOptions {
        cache_root,
        cache_only,
        cache_writes,
        fetch_policy,
        installed_dir,
        source_overrides,
        retain_documents,
        force_refresh,
        allow_stale_on_error,
    } = load;
    let module_base = options
        .base_dir
        .as_deref()
        .unwrap_or_else(|| path.parent().unwrap_or_else(|| Path::new(".")));
    let module_lease = if options.expand_includes {
        Some(super::client_policy_lease::ClientPolicyRead::open(module_base).await?)
    } else {
        None
    };
    let discovered =
        parse_file(path, options).with_context(|| format!("parse {}", path.display()))?;
    if let Some(lease) = &module_lease {
        lease.validate()?;
    }
    if !options.expand_includes {
        return Ok(ProfileWithDocuments {
            profile: discovered,
            remote_documents: BTreeMap::new(),
            remote_resources: Vec::new(),
        });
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
        return Ok(ProfileWithDocuments {
            profile: apply_loaded_modules(
                discovered,
                path,
                options,
                installed_dir,
                source_overrides,
            )?,
            remote_documents: BTreeMap::new(),
            remote_resources: Vec::new(),
        });
    }

    let cache_read = if fetch_policy.pinned_cache {
        None
    } else {
        Some(super::cache_generation::CacheRead::open(cache_root).await?)
    };
    let cache_writes = cache_writes
        && cache_read
            .as_ref()
            .is_none_or(|read| read.root == cache_root);
    let cache_root = cache_read
        .as_ref()
        .map_or(cache_root, |read| read.root.as_path());
    let mut fetch_policy = fetch_policy.clone();
    fetch_policy.pinned_cache = true;

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let remote_options = RemoteCacheOptions {
        cache_dir: cache_root.to_path_buf(),
        cache_only,
        cache_writes,
        force_refresh,
        allow_stale_on_error,
        redact_resource_urls: cache_only && !cache_writes,
        ..Default::default()
    };
    let mut loaded = HashMap::<String, LoadedDocument>::new();
    let mut processed = HashSet::<(String, IncludeSection)>::new();
    let mut total_bytes = 0_usize;

    while !pending.is_empty() {
        let mut ready = Vec::new();
        let mut scheduled = HashSet::new();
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
            let key = (next.url.clone(), next.section.clone());
            if processed.contains(&key) || !scheduled.insert(key) {
                continue;
            }
            ready.push(next);
        }

        let mut new_urls = HashSet::new();
        let fetch_urls: Vec<String> = ready
            .iter()
            .filter(|next| !loaded.contains_key(&next.url))
            .filter(|next| new_urls.insert(next.url.clone()))
            .map(|next| next.url.clone())
            .collect();
        if loaded.len().saturating_add(fetch_urls.len()) > MAX_REMOTE_INCLUDE_DOCUMENTS {
            bail!("remote include document limit exceeded ({MAX_REMOTE_INCLUDE_DOCUMENTS})");
        }

        let mut fetches = stream::iter(fetch_urls.into_iter().map(|url| async {
            let interval = if remote_options.force_refresh || remote_options.cache_only {
                REMOTE_INCLUDE_UPDATE_INTERVAL
            } else {
                let cached_options = RemoteCacheOptions {
                    cache_only: true,
                    cache_writes: false,
                    ..remote_options.clone()
                };
                remote_cache::load_text_with_policy(
                    &url,
                    base_dir,
                    "include",
                    "include",
                    REMOTE_INCLUDE_UPDATE_INTERVAL,
                    &cached_options,
                    &fetch_policy,
                )
                .await
                .ok()
                .and_then(|(text, _)| {
                    parse_str(
                        &text,
                        &ParseOptions {
                            expand_includes: false,
                            ..Default::default()
                        },
                    )
                    .ok()
                })
                .and_then(|profile| {
                    crate::profile::ManagedConfig::from_profile(&profile)
                        .ok()
                        .flatten()
                })
                .map_or(REMOTE_INCLUDE_UPDATE_INTERVAL, |managed| managed.interval)
            };
            let result = remote_cache::load_text_with_policy(
                &url,
                base_dir,
                "include",
                "include",
                interval,
                &remote_options,
                &fetch_policy,
            )
            .await
            .with_context(|| format!("load remote include {}", display_url(&url)));
            (url, result)
        }))
        .buffered(REMOTE_INCLUDE_LOAD_CONCURRENCY);

        while let Some((url, result)) = fetches.next().await {
            let (text, cache_path) = result?;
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
                    current_platform_only: options.current_platform_only,
                    ..Default::default()
                },
            )
            .map_err(|error| {
                if cache_writes && cache_path.starts_with(cache_root.join("include")) {
                    remote_cache::discard_cache_file(&cache_path);
                }
                anyhow::anyhow!(
                    "parse remote include {}: {}",
                    display_url(&url),
                    remote_parse_error_kind(&error)
                )
            })?;
            loaded.insert(
                url.clone(),
                LoadedDocument {
                    document: RemoteIncludeDocument {
                        source: PathBuf::from(display_url(&url)),
                        text,
                    },
                    discovery,
                },
            );
        }

        for next in ready {
            processed.insert((next.url.clone(), next.section.clone()));

            let mut ancestors = next.ancestors;
            ancestors.push(next.url.clone());
            let nested = include_references(&loaded[&next.url].discovery)
                .into_iter()
                .filter(|include| next.section.matches(&include.section));
            for include in nested {
                let url = resolve_remote_include_url(Some(&next.url), &include.path).map_err(
                    |error| {
                        anyhow::anyhow!(
                            "invalid nested remote include in {}: {error}",
                            display_url(&next.url)
                        )
                    },
                )?;
                pending.push(PendingInclude {
                    url,
                    depth: next.depth + 1,
                    ancestors: ancestors.clone(),
                    section: include.section,
                });
            }
        }
    }

    let mut remote_resources = loaded
        .iter()
        .map(|(url, document)| RemoteIncludeResource {
            url: url.clone(),
            update_interval: crate::profile::ManagedConfig::from_profile(&document.discovery)
                .ok()
                .flatten()
                .map_or(REMOTE_INCLUDE_UPDATE_INTERVAL, |managed| managed.interval),
        })
        .collect::<Vec<_>>();
    remote_resources.sort_by(|left, right| left.url.cmp(&right.url));
    let remote_documents = if retain_documents {
        loaded
            .iter()
            .map(|(url, document)| {
                let mut sections = processed
                    .iter()
                    .filter(|(origin, _)| origin == url)
                    .map(|(_, section)| (section.name.clone(), section.arg.clone()))
                    .collect::<Vec<_>>();
                sections.sort();
                (
                    url.clone(),
                    RetainedRemoteDocument {
                        text: Arc::from(document.document.text.as_str()),
                        sections,
                    },
                )
            })
            .collect()
    } else {
        BTreeMap::new()
    };
    let documents = loaded
        .into_iter()
        .map(|(url, loaded)| (url, loaded.document))
        .collect();
    let expanded = parse_file_with_remote_includes(path, options, documents)
        .with_context(|| format!("parse expanded profile {}", path.display()))?;
    if let Some(lease) = &module_lease {
        lease.validate()?;
    }
    Ok(ProfileWithDocuments {
        profile: apply_loaded_modules(expanded, path, options, installed_dir, source_overrides)?,
        remote_documents,
        remote_resources,
    })
}

pub fn apply_loaded_modules(
    profile: Profile,
    path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    source_overrides: Option<&crate::profile::ModuleSourceOverrides>,
) -> Result<Profile> {
    apply_loaded_modules_kind(
        profile,
        path,
        options,
        installed_dir,
        source_overrides,
        false,
    )
}

pub fn apply_planned_modules(
    profile: Profile,
    path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    sources: &crate::profile::ModuleSourceOverrides,
) -> Result<Profile> {
    apply_loaded_modules_kind(profile, path, options, installed_dir, Some(sources), true)
}

fn apply_loaded_modules_kind(
    mut profile: Profile,
    path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    source_overrides: Option<&crate::profile::ModuleSourceOverrides>,
    planned: bool,
) -> Result<Profile> {
    let mut instance_arguments = Default::default();
    let mut source_arguments = Default::default();
    if let Some(dir) = installed_dir {
        let catalog = crate::runtime::modules::ModuleCatalog::at(dir);
        instance_arguments = catalog.instance_arguments()?;
        source_arguments = catalog.local_arguments()?;
        catalog
            .merge_enabled_into_profile(&mut profile)
            .with_context(|| format!("apply installed modules for {}", path.display()))?;
        catalog.merge_enabled_local_into_profile(&mut profile, path)?;
    }
    let apply = if planned {
        crate::profile::apply_profile_modules_with_planned_sources
    } else {
        apply_profile_modules_with_sources
    };
    let mut profile = apply(
        profile,
        path,
        options,
        installed_dir,
        &instance_arguments,
        &source_arguments,
        source_overrides.unwrap_or(&Default::default()),
    )
    .with_context(|| format!("apply modules for {}", path.display()))?;
    if options.current_platform_only {
        profile.retain_current_platform();
    }
    Ok(profile)
}

/// Whether loading `path` would fetch remote include documents.
pub(crate) fn has_remote_includes(path: &Path, options: &ParseOptions) -> Result<bool> {
    let discovered =
        parse_file(path, options).with_context(|| format!("parse {}", path.display()))?;
    Ok(include_references(&discovered)
        .iter()
        .any(|include| remote_cache::looks_like_url(&include.path)))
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
    remote_cache::display_remote_resource(url)
}

fn remote_parse_error_kind(error: &crate::profile::ParseError) -> &'static str {
    match error {
        crate::profile::ParseError::At { .. } | crate::profile::ParseError::Coded { .. } => {
            "invalid profile syntax"
        }
        crate::profile::ParseError::Message(_) => "invalid profile",
        crate::profile::ParseError::Io(_) => "input/output error",
    }
}

#[cfg(test)]
#[path = "remote_include_lease_tests.rs"]
mod lease_tests;

#[cfg(test)]
#[path = "remote_include_wildcard_tests.rs"]
mod wildcard_tests;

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
    async fn local_profiles_do_not_depend_on_unrelated_remote_cache_metadata() {
        let root =
            std::env::temp_dir().join(format!("spike-local-include-{:x}", rand::random::<u64>()));
        std::fs::create_dir_all(&root).unwrap();
        let profile = root.join("profile.conf");
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("remote-cache.json"), b"invalid").unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let result = load_profile_with_cache(&profile, &ParseOptions::default(), &cache).await;
        std::fs::remove_dir_all(&root).unwrap();
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn independent_remote_includes_load_concurrently() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let arrived = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let arrived = arrived.clone();
            let notify = notify.clone();
            async move {
                for index in 0..2 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let arrived = arrived.clone();
                    let notify = notify.clone();
                    tokio::spawn(async move {
                        let mut request = [0u8; 1024];
                        assert!(socket.read(&mut request).await.unwrap() > 0);
                        arrived.fetch_add(1, Ordering::SeqCst);
                        notify.notify_waiters();
                        loop {
                            let notified = notify.notified();
                            if arrived.load(Ordering::SeqCst) == 2 {
                                break;
                            }
                            notified.await;
                        }
                        let body = format!(
                            "[Proxy]\nMock {index} = http, proxy-{index}.example.test, 8080\n"
                        );
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                    });
                }
            }
        });

        let root = std::env::temp_dir().join(format!(
            "spike-remote-include-parallel-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let profile_path = root.join("profile.conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            &profile_path,
            format!(
                "[Proxy]\n#!include http://{address}/one.conf\n\
                 #!include http://{address}/two.conf\n\
                 [Proxy Group]\nMain = select, Mock 0, Mock 1\n"
            ),
        )
        .unwrap();

        let profile = tokio::time::timeout(
            Duration::from_secs(3),
            load_profile_with_cache_mode(
                &profile_path,
                &ParseOptions {
                    expand_includes: true,
                    ..Default::default()
                },
                &root.join("cache"),
                false,
                false,
                &remote_cache::RemoteFetchPolicy::default(),
                None,
            ),
        )
        .await
        .expect("parallel remote include loading stalled")
        .unwrap();
        assert_eq!(arrived.load(Ordering::SeqCst), 2);
        assert_eq!(
            profile
                .sections_named("Proxy")
                .flat_map(|section| section.entries.iter())
                .filter(|entry| matches!(entry, Entry::Named { .. }))
                .count(),
            2
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn managed_include_interval_refreshes_without_retaining_editor_documents() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let root = std::env::temp_dir().join(format!(
            "spike-include-interval-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("profile.conf");
        let cache = root.join("cache");
        let url = format!("http://{address}/managed.conf");
        let source = format!("[Proxy]\n#!include {url}\n");
        std::fs::write(&path, &source).unwrap();
        let old = format!("#!MANAGED-CONFIG {url} interval=60\n[Proxy]\nOld = direct\n");
        let new = format!("#!MANAGED-CONFIG {url} interval=120\n[Proxy]\nNew = reject\n");
        let cache_file = remote_cache::cache_file(&cache, "include", &url);
        std::fs::create_dir_all(cache_file.parent().unwrap()).unwrap();
        std::fs::write(&cache_file, old).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache_file)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(61)),
            )
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new}",
                        new.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let loaded = tokio::time::timeout(
            Duration::from_secs(3),
            load_profile_documents(
                &path,
                &ParseOptions::default(),
                RemoteLoadOptions::new(&cache, &remote_cache::RemoteFetchPolicy::default()),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(loaded.remote_documents.is_empty());
        assert_eq!(loaded.remote_resources.len(), 1);
        assert_eq!(loaded.remote_resources[0].url, url);
        assert_eq!(
            loaded.remote_resources[0].update_interval,
            Duration::from_secs(120)
        );
        assert!(
            loaded
                .profile
                .sections_named("Proxy")
                .flat_map(|section| &section.entries)
                .any(|entry| matches!(entry, Entry::Named { name, .. } if name == "New"))
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        server.await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn forced_refresh_updates_fresh_nested_includes_and_rejects_stale_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let root =
            std::env::temp_dir().join(format!("spike-force-include-{:x}", rand::random::<u64>()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("profile.conf");
        let cache = root.join("cache");
        let url = format!("http://{address}/root.conf");
        let nested_url = format!("http://{address}/nested.conf");
        let source = format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,DIRECT\n");
        std::fs::write(&path, &source).unwrap();
        let cached_root = remote_cache::cache_file(&cache, "include", &url);
        let cached_nested = remote_cache::cache_file(&cache, "include", &nested_url);
        std::fs::create_dir_all(cached_root.parent().unwrap()).unwrap();
        let upstream_root = "[Proxy]\n#!include nested.conf\n";
        let old = "[Proxy]\nOld = http, old.example.test, 8080\n";
        let new = "[Proxy]\nNew = http, new.example.test, 8080\n";
        std::fs::write(&cached_root, upstream_root).unwrap();
        std::fs::write(&cached_nested, old).unwrap();
        let server = tokio::spawn(async move {
            for body in [Some(upstream_root), Some(new), None] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                let status = if body.is_some() {
                    "200 OK"
                } else {
                    "500 Failed"
                };
                let body = body.unwrap_or("");
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let options = ParseOptions::default();
        let policy = remote_cache::RemoteFetchPolicy::default();
        let load = |force| {
            load_profile_documents(
                &path,
                &options,
                RemoteLoadOptions {
                    retain_documents: true,
                    force_refresh: force,
                    ..RemoteLoadOptions::new(&cache, &policy)
                },
            )
        };
        let initial = load(false).await.unwrap();
        assert_eq!(initial.remote_documents[&nested_url].text.as_ref(), old);
        let refreshed = tokio::time::timeout(Duration::from_secs(3), load(true))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.remote_documents[&nested_url].text.as_ref(), new);
        assert_eq!(refreshed.remote_resources.len(), 2);
        assert!(
            refreshed
                .remote_resources
                .iter()
                .all(|resource| { resource.update_interval == REMOTE_INCLUDE_UPDATE_INTERVAL })
        );
        assert_eq!(std::fs::read_to_string(&cached_nested).unwrap(), new);
        assert!(load(true).await.is_err());
        assert_eq!(
            std::fs::read_to_string(&cached_root).unwrap(),
            upstream_root
        );
        assert_eq!(std::fs::read_to_string(&cached_nested).unwrap(), new);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        server.await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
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
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("parse remote include"));
        assert_eq!(std::fs::read_to_string(&cache_file).unwrap(), "[Proxy\n");
        std::fs::remove_dir_all(root).unwrap();
    }
}
