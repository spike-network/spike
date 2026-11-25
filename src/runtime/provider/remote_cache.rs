//! Shared HTTP(S) fetch + disk cache for policy-path / RULE-SET / DOMAIN-SET.

use super::cache_generation::CacheGeneration;
pub use super::cache_generation::{cache_file, write_cache_atomic};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

#[cfg(test)]
use std::cell::RefCell;
#[cfg(test)]
use std::io::Write;

const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[cfg(all(test, target_os = "macos"))]
mod traffic_tests;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct RemoteFetchFlightKey {
    cache_path: PathBuf,
    resource_kind: String,
    timeout: Duration,
    user_agent: String,
    max_bytes: usize,
    cache_writes: bool,
    redact_resource_urls: bool,
    require_cache_writes: bool,
    policy_engine: Option<usize>,
    traffic_owner: Option<usize>,
}

enum SharedRemoteFetch {
    Success(Arc<Vec<u8>>),
    Failure(Arc<str>),
}

struct RemoteFetchFlight {
    result: tokio::sync::OnceCell<SharedRemoteFetch>,
}

static REMOTE_FETCH_FLIGHTS: OnceLock<
    Mutex<HashMap<RemoteFetchFlightKey, Weak<RemoteFetchFlight>>>,
> = OnceLock::new();

const MACOS_SYSTEM_CURL: &str = "/usr/bin/curl";

#[cfg(test)]
#[derive(Default)]
struct MacosLanCurlTestHooks {
    treat_as_macos: bool,
    fail_native: bool,
    program: Option<PathBuf>,
}

#[cfg(test)]
#[tokio::test]
async fn resource_load_tracking_ignores_cached_reads_and_records_failures_without_network() {
    let root = std::env::temp_dir().join(format!(
        "spike-resource-outcomes-{:032x}",
        rand::random::<u128>()
    ));
    crate::runtime::directories::ensure_private_directory(&root).unwrap();
    let generation = Arc::new(CacheGeneration::begin(&root).await.unwrap());
    let policy = RemoteFetchPolicy {
        pinned_cache: true,
        cache_generation: Some(generation.clone()),
        ..Default::default()
    };
    let url = "https://example.test/mock-list";
    let cache = cache_file(generation.directory(), "ruleset", url);
    crate::runtime::directories::ensure_private_directory(cache.parent().unwrap()).unwrap();
    write_cache_atomic(&cache, b"mock cached").unwrap();
    let options = RemoteCacheOptions {
        cache_dir: generation.directory().into(),
        cache_only: true,
        ..Default::default()
    };
    let (text, _) = load_text_with_policy(
        url,
        &root,
        "ruleset",
        "ruleset",
        Duration::MAX,
        &options,
        &policy,
    )
    .await
    .unwrap();
    assert_eq!(text, "mock cached");
    assert!(generation.provider_loads().take().is_empty());
    let options = RemoteCacheOptions {
        cache_only: false,
        ..options
    };
    let invalid = "https://[2001:db8::";
    assert!(
        load_text_with_policy(
            invalid,
            &root,
            "ruleset",
            "ruleset",
            Duration::MAX,
            &options,
            &policy
        )
        .await
        .is_err()
    );
    let outcomes = generation.provider_loads().take();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].source, invalid);
    assert!(outcomes[0].error.is_some());
    assert!(generation.provider_loads().take().is_empty());
    drop(policy);
    drop(generation);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
thread_local! {
    static MACOS_LAN_CURL_TEST_HOOKS: RefCell<MacosLanCurlTestHooks> =
        const { RefCell::new(MacosLanCurlTestHooks {
            treat_as_macos: false,
            fail_native: false,
            program: None,
        }) };
}

fn remote_fetch_flight(key: &RemoteFetchFlightKey) -> Arc<RemoteFetchFlight> {
    let mut flights = REMOTE_FETCH_FLIGHTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    flights.retain(|_, flight| flight.strong_count() > 0);
    if let Some(flight) = flights.get(key).and_then(Weak::upgrade) {
        return flight;
    }
    let flight = Arc::new(RemoteFetchFlight {
        result: tokio::sync::OnceCell::new(),
    });
    flights.insert(key.clone(), Arc::downgrade(&flight));
    flight
}

/// Network path used by Spike-owned remote resource requests.
///
/// A live runtime routes each request through the active Router + PolicyEngine.
/// Cold startup has no complete policy graph yet, so it uses Spike's DIRECT
/// outbound as an explicit bootstrap policy instead of a separate HTTP stack.
#[derive(Clone, Default)]
pub struct RemoteFetchPolicy {
    routing: Option<Arc<dyn RemoteFetchRouter>>,
    metrics: Option<Arc<crate::runtime::stats::RuntimeMetrics>>,
    pub(crate) require_cache_writes: bool,
    pub pinned_cache: bool,
    pub(crate) cache_generation: Option<Arc<CacheGeneration>>,
    /// Network-setting TFO override for bootstrap DIRECT dials. A live runtime
    /// dials through its engine, which already carries the override.
    pub(crate) bootstrap_tfo_override: Option<bool>,
}

pub(crate) struct RemoteRouteMatch {
    pub(crate) policy: String,
    pub(crate) rule_type: String,
    pub(crate) resolved_addresses: crate::runtime::outbound::ResolvedAddresses,
}

pub(crate) trait RemoteFetchRouter: Send + Sync {
    fn engine_identity(&self) -> usize;
    fn dial_options(&self) -> crate::runtime::outbound::DialOptions;
    fn match_route(
        &self,
        meta: &crate::runtime::network::RequestMeta,
        resolved: crate::runtime::outbound::ResolvedAddresses,
    ) -> RemoteRouteMatch;
    fn explain_policy_error<'a>(
        &'a self,
        policy: &'a str,
        host: &'a str,
        protocol: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>>;
    fn dial_with_resolution<'a>(
        &'a self,
        policy: &'a str,
        host: &'a str,
        port: u16,
        resolved: crate::runtime::outbound::ResolvedAddresses,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<spike_transport::AnyStream>> + Send + 'a>,
    >;
}

impl std::fmt::Debug for RemoteFetchPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteFetchPolicy")
            .field("mode", &self.mode())
            .finish()
    }
}

impl RemoteFetchPolicy {
    pub(crate) fn bootstrap(metrics: Arc<crate::runtime::stats::RuntimeMetrics>) -> Self {
        Self {
            metrics: Some(metrics),
            ..Self::default()
        }
    }

    pub(crate) fn with_routing(
        metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
        routing: Arc<dyn RemoteFetchRouter>,
    ) -> Self {
        Self {
            metrics: Some(metrics),
            require_cache_writes: false,
            pinned_cache: false,
            cache_generation: None,
            bootstrap_tfo_override: None,
            routing: Some(routing),
        }
    }

    fn traffic_context(&self) -> spike_transport::tasks::WorkerContext {
        let context = spike_transport::tasks::WorkerContext::capture();
        match &self.metrics {
            Some(metrics) => context
                .with_tcp_traffic(metrics.tcp_traffic_context())
                .with_udp_traffic(metrics.udp_traffic_context()),
            None => context
                .with_tcp_traffic(spike_transport::TcpTrafficContext::default())
                .with_udp_traffic(spike_transport::UdpTrafficContext::default()),
        }
    }

    fn bootstrap_dial_options(&self, timeout: Duration) -> crate::runtime::outbound::DialOptions {
        crate::runtime::outbound::DialOptions {
            ipv6: true,
            read_etc_hosts: true,
            tfo_override: self.bootstrap_tfo_override,
            timeout,
            ..crate::runtime::outbound::DialOptions::default()
        }
    }

    fn mode(&self) -> &'static str {
        if self.routing.is_some() {
            "runtime-policy"
        } else {
            "bootstrap-direct"
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteCacheOptions {
    pub cache_dir: PathBuf,
    pub force_refresh: bool,
    /// Persist fetched resources and create cache directories.
    pub cache_writes: bool,
    /// Read an existing cache entry without attempting network access.
    pub cache_only: bool,
    /// Return an existing stale cache entry before network I/O. Callers that
    /// enable this must arrange a separate revalidation path.
    pub prefer_stale_cache: bool,
    /// Permit a failed network fetch to return an older validated cache file.
    pub allow_stale_on_error: bool,
    pub timeout: Duration,
    pub user_agent: String,
    pub max_bytes: usize,
    /// Hide source path/query parameters in diagnostics for private editor reads.
    pub redact_resource_urls: bool,
}

impl Default for RemoteCacheOptions {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_root().join("remote"),
            force_refresh: false,
            cache_writes: true,
            cache_only: false,
            prefer_stale_cache: false,
            allow_stale_on_error: true,
            timeout: Duration::from_secs(30),
            user_agent: format!("spike/{}", env!("CARGO_PKG_VERSION")),
            max_bytes: DEFAULT_MAX_BYTES,
            redact_resource_urls: false,
        }
    }
}

pub fn default_cache_root() -> PathBuf {
    crate::runtime::RuntimeDirectories::default().cache_dir
}

pub use crate::runtime::url_pattern::{display_remote_resource, looks_like_url, redact_remote_url};

pub fn resolve_local(base: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub(crate) fn discard_cache_file(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            if let Err(error) = fs::remove_file(path) {
                warn!(error = %error, path = %path.display(), "failed to discard invalid remote cache");
            }
        }
        Ok(_) => warn!(path = %path.display(), "invalid remote cache is not a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            warn!(error = %error, path = %path.display(), "failed to inspect invalid remote cache");
        }
    }
}

/// Load local path or remote URL text with caching for URLs.
#[cfg(test)]
pub async fn load_text(
    path_or_url: &str,
    base_dir: &Path,
    namespace: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
) -> Result<(String, PathBuf)> {
    load_text_with_policy(
        path_or_url,
        base_dir,
        namespace,
        namespace,
        update_interval,
        opts,
        &RemoteFetchPolicy::default(),
    )
    .await
}

pub async fn load_text_with_policy(
    path_or_url: &str,
    base_dir: &Path,
    namespace: &str,
    resource_kind: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(String, PathBuf)> {
    let result = async {
        let (bytes, path) = load_bytes_with_policy(
            path_or_url,
            base_dir,
            namespace,
            resource_kind,
            update_interval,
            opts,
            fetch_policy,
        )
        .await?;
        let text =
            String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))?;
        Ok((text, path))
    }
    .await;
    if let Some(generation) = &fetch_policy.cache_generation {
        if !looks_like_url(path_or_url) {
            generation.provider_loads().record(
                resource_kind,
                path_or_url,
                result
                    .as_ref()
                    .err()
                    .map(|error: &anyhow::Error| format!("{error:#}")),
            );
        } else if result.is_err() {
            generation.provider_loads().fail_if_recorded(
                resource_kind,
                path_or_url,
                "External resource text could not be loaded.",
            );
        }
    }
    result
}

pub(crate) async fn load_bytes_with_policy(
    path_or_url: &str,
    base_dir: &Path,
    namespace: &str,
    resource_kind: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(Vec<u8>, PathBuf)> {
    // Rule resources have their own memory budget; executable/configuration
    // documents retain the smaller default. Explicit caller budgets still win.
    let mut resource_options = opts.clone();
    if resource_kind == "ruleset" && opts.max_bytes == DEFAULT_MAX_BYTES {
        resource_options.max_bytes = crate::profile::DEFAULT_MAX_RULESET_SOURCE_BYTES;
    }
    let opts = &resource_options;
    if looks_like_url(path_or_url) {
        return fetch_url_cached(
            path_or_url,
            namespace,
            resource_kind,
            update_interval,
            opts,
            fetch_policy,
        )
        .await;
    }
    let path = resolve_local(base_dir, path_or_url);
    let bytes = read_bounded_bytes_async(&path, opts.max_bytes, false)
        .await
        .with_context(|| format!("read {}", path.display()))?;
    Ok((bytes, path))
}

async fn fetch_url_cached(
    url: &str,
    namespace: &str,
    resource_kind: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(Vec<u8>, PathBuf)> {
    let result = fetch_url_cached_inner(
        url,
        namespace,
        resource_kind,
        update_interval,
        opts,
        fetch_policy,
    )
    .await;
    if !opts.cache_only
        && let Err(error) = &result
        && let Some(generation) = &fetch_policy.cache_generation
    {
        generation
            .provider_loads()
            .record(resource_kind, url, Some(format!("{error:#}")));
    }
    result
}

async fn fetch_url_cached_inner(
    url: &str,
    namespace: &str,
    resource_kind: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(Vec<u8>, PathBuf)> {
    let parsed_url = validate_remote_url(url, resource_kind)?;
    let safe_url = if opts.redact_resource_urls {
        redact_remote_url(url)
    } else {
        display_remote_resource(url)
    };
    let resolved_dir = if fetch_policy.pinned_cache {
        opts.cache_dir.clone()
    } else {
        super::cache_generation::resolve_cache_dir(&opts.cache_dir)?
    };
    let cache_path = cache_file(&resolved_dir, namespace, url);
    if opts.cache_only {
        let bytes = read_bounded_bytes_async(&cache_path, opts.max_bytes, true)
            .await
            .with_context(|| {
                format!(
                    "no usable cached remote resource for {safe_url} at {}",
                    cache_path.display()
                )
            })?;
        debug!(url = %safe_url, resource = resource_kind, "remote cache-only hit");
        return Ok((bytes, cache_path));
    }
    // Only snapshot-owned staging (or the legacy layout before migration) is
    // writable. Standalone parsers must never mutate a published generation.
    let mut cache_writable = opts.cache_writes && resolved_dir == opts.cache_dir;
    if fetch_policy.require_cache_writes && opts.cache_writes && !cache_writable {
        bail!("remote resource write requires a staged cache generation");
    }
    if cache_writable
        && let Some(parent) = cache_path.parent()
        && let Err(error) =
            ensure_cache_directory(parent, fetch_policy.cache_generation.clone()).await
    {
        if fetch_policy.require_cache_writes {
            return Err(error).context("create staged remote cache directory");
        }
        cache_writable = false;
        warn!(error = %error, path = %parent.display(), "failed to create remote cache directory");
    }

    if !opts.force_refresh
        && let Some(age) = regular_file_age(&cache_path)
        && (age < update_interval || opts.prefer_stale_cache)
    {
        match read_bounded_bytes_async(&cache_path, opts.max_bytes, true).await {
            Ok(bytes) => {
                if age < update_interval {
                    debug!(url = %safe_url, age_secs = age.as_secs(), resource = resource_kind, "remote cache hit");
                } else {
                    debug!(url = %safe_url, age_secs = age.as_secs(), resource = resource_kind, "preferred stale remote cache hit");
                }
                return Ok((bytes, cache_path));
            }
            Err(error) => {
                warn!(url = %safe_url, error = %error, "remote cache is unusable; refetching");
            }
        }
    }

    info!(url = %safe_url, resource = resource_kind, route_mode = fetch_policy.mode(), "fetching remote resource");
    let flight_key = RemoteFetchFlightKey {
        cache_path: cache_path.clone(),
        resource_kind: resource_kind.to_string(),
        timeout: opts.timeout,
        user_agent: opts.user_agent.clone(),
        max_bytes: opts.max_bytes,
        cache_writes: cache_writable,
        redact_resource_urls: opts.redact_resource_urls,
        require_cache_writes: fetch_policy.require_cache_writes,
        policy_engine: fetch_policy
            .routing
            .as_ref()
            .map(|routing| routing.engine_identity()),
        traffic_owner: fetch_policy
            .metrics
            .as_ref()
            .map(|metrics| Arc::as_ptr(metrics) as usize),
    };
    let flight = remote_fetch_flight(&flight_key);
    let shared = flight
        .result
        .get_or_init(|| async {
            match fetch_remote_bytes(parsed_url, resource_kind, opts, fetch_policy).await {
                Ok(bytes) => {
                    if cache_writable
                        && let Err(error) = write_cache_atomic_async(&cache_path, &bytes, fetch_policy.cache_generation.clone()).await
                    {
                        if fetch_policy.require_cache_writes {
                            return SharedRemoteFetch::Failure(Arc::from(format!(
                                "write staged remote cache: {error:#}"
                            )));
                        }
                        warn!(error = %error, path = %cache_path.display(), "failed to replace remote cache");
                    }
                    SharedRemoteFetch::Success(Arc::new(bytes))
                }
                Err(error) => SharedRemoteFetch::Failure(Arc::from(if opts.redact_resource_urls {
                    "remote resource fetch failed".to_string()
                } else { format!("{error:#}") })),
            }
        })
        .await;
    match shared {
        SharedRemoteFetch::Success(bytes) => {
            if let Some(generation) = &fetch_policy.cache_generation {
                generation.provider_loads().record(resource_kind, url, None);
            }
            let bytes = bytes.as_ref().clone();
            Ok((bytes, cache_path))
        }
        SharedRemoteFetch::Failure(fetch_error) => {
            if let Some(generation) = &fetch_policy.cache_generation {
                generation.provider_loads().record(
                    resource_kind,
                    url,
                    Some(fetch_error.to_string()),
                );
            }
            let fetch_error = anyhow::anyhow!(fetch_error.to_string());
            if !opts.allow_stale_on_error {
                return Err(fetch_error);
            }
            match read_bounded_bytes_async(&cache_path, opts.max_bytes, true).await {
                Ok(bytes) => {
                    warn!(url = %safe_url, error = %fetch_error, "remote fetch failed; using stale cache");
                    Ok((bytes, cache_path))
                }
                Err(cache_error) => Err(fetch_error).with_context(|| {
                    format!(
                        "no usable stale cache at {} ({cache_error})",
                        cache_path.display()
                    )
                }),
            }
        }
    }
}

pub(crate) fn next_refresh_after(
    cache_dir: &Path,
    namespace: &str,
    url: &str,
    update_interval: Duration,
) -> Duration {
    super::cache_generation::resolve_cache_dir(cache_dir)
        .ok()
        .and_then(|directory| regular_file_age(&cache_file(&directory, namespace, url)))
        .map(|age| update_interval.saturating_sub(age))
        .unwrap_or(Duration::ZERO)
}

/// Unix mtime of a remote cache entry, if a regular file exists.
pub(crate) fn cache_mtime_unix(cache_dir: &Path, namespace: &str, url: &str) -> Option<u64> {
    let directory = super::cache_generation::resolve_cache_dir(cache_dir).ok()?;
    file_mtime_unix(&cache_file(&directory, namespace, url))
}

/// Unix mtime of a local path, if a regular file exists.
pub(crate) fn file_mtime_unix(path: &Path) -> Option<u64> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

/// Bump a remote cache entry's mtime to now so inventory "last updated"
/// reflects an operator refresh even when the body is unchanged.
pub(crate) fn touch_cache_mtime(cache_dir: &Path, namespace: &str, url: &str) -> bool {
    let Ok(directory) = super::cache_generation::resolve_cache_dir(cache_dir) else {
        return false;
    };
    let path = cache_file(&directory, namespace, url);
    let file = match fs::OpenOptions::new().write(true).open(&path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    file.set_modified(SystemTime::now()).is_ok()
}

fn validate_remote_url(raw: &str, resource_kind: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).context("invalid remote URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("remote URL userinfo is not allowed");
    }
    if url.fragment().is_some() {
        bail!("remote URL fragments are not allowed");
    }
    if !remote_url_allowed(&url, resource_kind) {
        bail!(
            "insecure public HTTP remote URL is not allowed: {}",
            display_remote_resource(raw)
        );
    }
    Ok(url)
}

fn remote_url_allowed(url: &reqwest::Url, resource_kind: &str) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some_and(|h| !is_dangerous_host(h)),
        "http" => url.host_str().is_some_and(|h| {
            is_local_http_host(h) || (public_http_allowed(resource_kind) && !is_dangerous_host(h))
        }),
        _ => false,
    }
}

/// Rule lists and policy-path lists are commonly served over plain HTTP, so
/// public HTTP is accepted for them. Scripts, includes, modules and profiles
/// can change behavior beyond a list and still require HTTPS.
fn public_http_allowed(resource_kind: &str) -> bool {
    matches!(resource_kind, "ruleset" | "policy-path")
}

fn is_dangerous_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_dangerous_v4(ip),
        Ok(IpAddr::V6(ip)) => is_dangerous_v6(ip),
        Err(_) => false,
    }
}

fn is_local_http_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00 == 0xfc00),
        Err(_) => false,
    }
}

fn is_dangerous_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.octets() == [169, 254, 169, 254] // cloud metadata
}

fn is_dangerous_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xfe00 == 0xfc00) // ULA
        || (ip.segments()[0] & 0xffc0 == 0xfe80) // link-local
}

pub(crate) async fn fetch_bytes_with_policy(
    raw_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<u8>> {
    let result = async {
        let url = validate_remote_url(raw_url, resource_kind)?;
        fetch_remote_bytes(url, resource_kind, opts, fetch_policy).await
    }
    .await;
    if let Some(generation) = &fetch_policy.cache_generation {
        generation.provider_loads().record(
            resource_kind,
            raw_url,
            result
                .as_ref()
                .err()
                .map(|error: &anyhow::Error| format!("{error:#}")),
        );
    }
    result
}

async fn fetch_remote_bytes(
    url: reqwest::Url,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<u8>> {
    tokio::time::timeout(
        opts.timeout,
        fetch_policy
            .traffic_context()
            .scope(fetch_remote_bytes_inner(
                url,
                resource_kind,
                opts,
                fetch_policy,
            )),
    )
    .await
    .with_context(|| {
        format!(
            "{} download timed out after {:?}",
            resource_kind, opts.timeout
        )
    })?
}

async fn fetch_remote_bytes_inner(
    mut url: reqwest::Url,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<u8>> {
    for redirect_count in 0..=MAX_REDIRECTS {
        let safe_url = if opts.redact_resource_urls {
            redact_remote_url(url.as_str())
        } else {
            display_remote_resource(url.as_str())
        };
        let response = fetch_once(&url, &safe_url, resource_kind, opts, fetch_policy).await?;
        if is_follow_redirect(response.status) {
            if redirect_count == MAX_REDIRECTS {
                bail!("too many remote redirects for {safe_url}");
            }
            let location = response
                .headers
                .get(hyper::header::LOCATION)
                .context("remote redirect is missing Location")?
                .to_str()
                .context("remote redirect Location is not valid text")?;
            let next = url
                .join(location)
                .context("remote redirect Location is not a valid URL")?;
            if url.scheme() == "https" && next.scheme() == "http" {
                bail!("remote redirect cannot downgrade from HTTPS");
            }
            url = validate_remote_url(next.as_str(), resource_kind)?;
            continue;
        }
        if !response.status.is_success() {
            bail!("{safe_url} HTTP {}", response.status);
        }
        return decode_response_body(
            response.body,
            response
                .headers
                .get(hyper::header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            opts.max_bytes,
            &safe_url,
        )
        .await;
    }
    unreachable!("redirect loop is bounded")
}

struct PolicyHttpResponse {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: Vec<u8>,
}

struct ClassifiedRemoteFetch {
    host: String,
    port: u16,
    uses_direct: bool,
    selected_policy: String,
    route_policy: String,
    matched_rule: String,
    resolved_addresses: crate::runtime::outbound::ResolvedAddresses,
    empty_group: bool,
    bootstrap_error: Option<String>,
    lan_addresses: Vec<IpAddr>,
    ipv4_only: bool,
}

async fn fetch_once(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<PolicyHttpResponse> {
    let classified = classify_remote_fetch(url, safe_url, resource_kind, fetch_policy).await?;
    #[cfg(test)]
    if macos_lan_curl_test_fail_native() {
        return recover_macos_lan_curl(
            url,
            safe_url,
            resource_kind,
            opts,
            &classified,
            anyhow::anyhow!("native LAN fetch failed (test)"),
        )
        .await;
    }
    match fetch_once_native(
        url,
        safe_url,
        resource_kind,
        opts,
        fetch_policy,
        &classified,
    )
    .await
    {
        Ok(response) => Ok(response),
        Err(error) => {
            recover_macos_lan_curl(url, safe_url, resource_kind, opts, &classified, error).await
        }
    }
}

async fn classify_remote_fetch(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<ClassifiedRemoteFetch> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .context("remote URL has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = url
        .port_or_known_default()
        .context("remote URL has no port")?;
    let ipv4_only = fetch_policy
        .routing
        .as_ref()
        .is_some_and(|routing| !routing.dial_options().ipv6);
    let mut resolved_ips = bootstrap_host_addresses(host).await;
    if ipv4_only {
        resolved_ips.retain(IpAddr::is_ipv4);
    }
    let lan_addresses = lan_fetch_addresses(host, &resolved_ips);
    let resolved_ip = resolved_ips.first().copied();
    let resolved_addresses = crate::runtime::outbound::ResolvedAddresses::resolved(resolved_ips);
    let protocol = if scheme == "https" { "HTTPS" } else { "HTTP" };

    let Some(routing) = &fetch_policy.routing else {
        return Ok(ClassifiedRemoteFetch {
            host: host.to_string(),
            port,
            uses_direct: true,
            selected_policy: "DIRECT".to_string(),
            route_policy: "DIRECT".to_string(),
            matched_rule: "BOOTSTRAP".to_string(),
            resolved_addresses,
            empty_group: false,
            bootstrap_error: None,
            lan_addresses,
            ipv4_only,
        });
    };

    let meta = crate::runtime::network::RequestMeta {
        host: host.to_string(),
        port,
        ip: resolved_ip,
        protocol: Some(protocol.to_string()),
        url: Some(url.as_str().to_string()),
        dns_failed: resolved_ip.is_none() && host.parse::<IpAddr>().is_err(),
        ..Default::default()
    };
    let route = routing.match_route(&meta, resolved_addresses);
    if crate::runtime::general::GeneralSettings::is_reject_policy(&route.policy) {
        bail!(
            "{resource_kind} request to {safe_url} blocked by policy `{}` (rule {})",
            route.policy,
            route.rule_type
        );
    }
    let explanation_error = routing
        .explain_policy_error(&route.policy, host, protocol)
        .await;
    let bootstrap_error = explanation_error
        .as_deref()
        .filter(|error| error.contains("has no members"))
        .map(str::to_string);
    let empty_group = bootstrap_error.is_some();
    let uses_direct = empty_group || route.policy == "DIRECT";
    let route_policy = route.policy.clone();
    let selected_policy = if empty_group {
        "DIRECT".to_string()
    } else {
        route.policy
    };
    Ok(ClassifiedRemoteFetch {
        host: host.to_string(),
        port,
        uses_direct,
        selected_policy,
        route_policy,
        matched_rule: route.rule_type,
        resolved_addresses: route.resolved_addresses,
        empty_group,
        bootstrap_error,
        lan_addresses,
        ipv4_only,
    })
}

async fn recover_macos_lan_curl(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    classified: &ClassifiedRemoteFetch,
    error: anyhow::Error,
) -> Result<PolicyHttpResponse> {
    if !lan_curl_fallback_enabled(classified.uses_direct, &classified.lan_addresses) {
        return Err(error);
    }
    warn!(
        url = %safe_url,
        resource = resource_kind,
        error = %error,
        "native LAN fetch failed; retrying with system curl"
    );
    match fetch_via_system_curl(
        url,
        safe_url,
        resource_kind,
        opts,
        &classified.lan_addresses,
        classified.ipv4_only,
    )
    .await
    {
        Ok(response) => {
            info!(
                url = %safe_url,
                resource = resource_kind,
                "remote resource recovered via system curl"
            );
            Ok(response)
        }
        Err(curl_error) => {
            Err(error).context(format!("system curl fallback failed: {curl_error:#}"))
        }
    }
}

async fn fetch_once_native(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
    classified: &ClassifiedRemoteFetch,
) -> Result<PolicyHttpResponse> {
    let scheme = url.scheme();
    let host = classified.host.as_str();
    let port = classified.port;

    let (stream, selected_policy, matched_rule) = if let Some(routing) = &fetch_policy.routing {
        if classified.empty_group {
            warn!(
                url = safe_url,
                resource = resource_kind,
                policy = %classified.route_policy,
                error = classified.bootstrap_error.as_deref().unwrap_or("has no members"),
                "remote resource policy is not bootstrapped; falling back to Spike DIRECT"
            );
            let stream = dial_bootstrap_direct(
                host,
                port,
                routing.dial_options(),
                classified.resolved_addresses.clone(),
                resource_kind,
            )
            .await?;
            (
                stream,
                classified.selected_policy.clone(),
                classified.matched_rule.clone(),
            )
        } else {
            let stream = routing
                .dial_with_resolution(
                    &classified.selected_policy,
                    host,
                    port,
                    classified.resolved_addresses.clone(),
                )
                .await
                .with_context(|| {
                    format!(
                        "dial {resource_kind} host {host}:{port} via policy `{}`",
                        classified.selected_policy
                    )
                })?;
            (
                stream,
                classified.selected_policy.clone(),
                classified.matched_rule.clone(),
            )
        }
    } else {
        let stream = dial_bootstrap_direct(
            host,
            port,
            fetch_policy.bootstrap_dial_options(opts.timeout),
            classified.resolved_addresses.clone(),
            resource_kind,
        )
        .await?;
        (
            stream,
            classified.selected_policy.clone(),
            classified.matched_rule.clone(),
        )
    };

    let final_node = stream
        .outbound_route()
        .map(|route| route.node())
        .unwrap_or(selected_policy.as_str());
    let policy_chain = stream
        .outbound_route()
        .map(|route| route.policy_chain().join(" -> "))
        .unwrap_or_else(|| selected_policy.clone());
    info!(
        url = safe_url,
        resource = resource_kind,
        route_mode = fetch_policy.mode(),
        policy = %selected_policy,
        final_node = %final_node,
        policy_chain = %policy_chain,
        rule = %matched_rule,
        "remote resource request routed"
    );

    let (stream, http_protocol) = if scheme == "https" {
        wrap_remote_tls(stream, host)
            .await
            .with_context(|| format!("TLS for {resource_kind} host {host}"))?
    } else {
        (stream, PolicyHttpProtocol::Http1)
    };

    let path_and_query = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let authority = url.host().context("remote URL has no host")?.to_string();
    let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        authority
    } else {
        format!("{authority}:{port}")
    };
    let request_uri = match http_protocol {
        PolicyHttpProtocol::Http1 if path_and_query.is_empty() => "/",
        PolicyHttpProtocol::Http1 => path_and_query.as_str(),
        PolicyHttpProtocol::Http2 => url.as_str(),
    };
    let mut request = Request::get(request_uri);
    request = request
        .header(hyper::header::HOST, host_header)
        .header(hyper::header::USER_AGENT, &opts.user_agent)
        .header(
            hyper::header::ACCEPT,
            "text/plain, application/octet-stream, */*",
        )
        .header(hyper::header::ACCEPT_ENCODING, "gzip");
    if matches!(http_protocol, PolicyHttpProtocol::Http1) {
        request = request.header(hyper::header::CONNECTION, "close");
    }
    let request = request
        .body(Full::new(Bytes::new()))
        .context("build remote resource request")?;

    let response = match http_protocol {
        PolicyHttpProtocol::Http1 => {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .context("remote resource HTTP/1.1 handshake")?;
            spike_transport::tasks::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "remote resource HTTP/1.1 connection ended");
                }
            });
            sender
                .send_request(request)
                .await
                .with_context(|| format!("send request to {safe_url}"))?
        }
        PolicyHttpProtocol::Http2 => {
            let (mut sender, connection) = hyper::client::conn::http2::handshake(
                crate::runtime::dns::ConnectorExecutor::new(),
                TokioIo::new(stream),
            )
            .await
            .context("remote resource HTTP/2 handshake")?;
            spike_transport::tasks::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "remote resource HTTP/2 connection ended");
                }
            });
            sender
                .send_request(request)
                .await
                .with_context(|| format!("send request to {safe_url}"))?
        }
    };
    let status = response.status();
    let headers = response.headers().clone();
    if is_follow_redirect(status) {
        return Ok(PolicyHttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }
    if headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > opts.max_bytes as u64)
    {
        bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
    }
    let mut body = Vec::new();
    let mut incoming = response.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.with_context(|| format!("read {safe_url}"))?;
        if let Some(data) = frame.data_ref() {
            let new_len = body
                .len()
                .checked_add(data.len())
                .context("remote response length overflow")?;
            if new_len > opts.max_bytes {
                bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
            }
            body.extend_from_slice(data);
        }
    }
    Ok(PolicyHttpResponse {
        status,
        headers,
        body,
    })
}

fn lan_fetch_addresses(host: &str, resolved: &[IpAddr]) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = resolved
        .iter()
        .copied()
        .filter(|ip| is_macos_lan_fetch_address(*ip))
        .collect();
    if addresses.is_empty()
        && let Ok(ip) = host.parse::<IpAddr>()
        && is_macos_lan_fetch_address(ip)
    {
        addresses.push(ip);
    }
    addresses
}

fn is_macos_lan_fetch_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => is_macos_lan_fetch_v4(address),
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_macos_lan_fetch_v4(mapped);
            }
            let first = address.segments()[0];
            address.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    }
}

fn is_macos_lan_fetch_v4(address: Ipv4Addr) -> bool {
    if address.octets() == [169, 254, 169, 254] {
        return false;
    }
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || (address.octets()[0] == 100 && address.octets()[1] & 0xc0 == 64)
}

/// macOS Local Network privacy can reject ad-hoc signed processes with
/// `EHOSTUNREACH` while `/usr/bin/curl` is still allowed. Only DIRECT
/// fetches are retried so a selected proxy policy is never bypassed.
fn lan_curl_fallback_enabled(uses_direct: bool, lan_addresses: &[IpAddr]) -> bool {
    uses_direct && !lan_addresses.is_empty() && macos_lan_curl_runtime_enabled()
}

fn macos_lan_curl_runtime_enabled() -> bool {
    #[cfg(test)]
    if MACOS_LAN_CURL_TEST_HOOKS.with(|hooks| hooks.borrow().treat_as_macos) {
        return true;
    }
    cfg!(target_os = "macos")
}

fn system_curl_program() -> PathBuf {
    #[cfg(test)]
    if let Some(program) = MACOS_LAN_CURL_TEST_HOOKS.with(|hooks| hooks.borrow().program.clone()) {
        return program;
    }
    PathBuf::from(MACOS_SYSTEM_CURL)
}

#[cfg(test)]
fn macos_lan_curl_test_fail_native() -> bool {
    MACOS_LAN_CURL_TEST_HOOKS.with(|hooks| hooks.borrow().fail_native)
}

fn macos_system_curl_args(
    url: &reqwest::Url,
    opts: &RemoteCacheOptions,
    lan_addresses: &[IpAddr],
    ipv4_only: bool,
    header_path: &Path,
    body_path: &Path,
) -> Vec<String> {
    let timeout = format!("{:.3}", opts.timeout.as_secs_f64().max(0.001));
    let mut args = vec![
        "-q".into(),
        "--silent".into(),
        "--show-error".into(),
        "--globoff".into(),
        "--proto".into(),
        "=http,https".into(),
        "--http1.1".into(),
        "--max-redirs".into(),
        "0".into(),
        "--noproxy".into(),
        "*".into(),
        "--proxy".into(),
        String::new(),
        "--user-agent".into(),
        opts.user_agent.clone(),
        "--header".into(),
        "Accept: text/plain, application/octet-stream, */*".into(),
        "--header".into(),
        "Accept-Encoding: gzip".into(),
        "--max-filesize".into(),
        opts.max_bytes.to_string(),
        "--max-time".into(),
        timeout.clone(),
        "--connect-timeout".into(),
        timeout,
        "--dump-header".into(),
        header_path.display().to_string(),
        "--output".into(),
        body_path.display().to_string(),
    ];
    if ipv4_only {
        args.push("--ipv4".into());
    }
    if let Some(host) = url.host_str()
        && host.parse::<IpAddr>().is_err()
        && let Some(port) = url.port_or_known_default()
    {
        for ip in lan_addresses {
            if ipv4_only && ip.is_ipv6() {
                continue;
            }
            args.push("--resolve".into());
            args.push(format!("{host}:{port}:{ip}"));
        }
    }
    args.push("--url".into());
    args.push(url.as_str().to_string());
    args
}

fn parse_curl_status_line(line: &str) -> Option<StatusCode> {
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    StatusCode::from_u16(parts.next()?.parse().ok()?).ok()
}

fn parse_curl_dump_headers(raw: &str) -> Result<(StatusCode, hyper::HeaderMap)> {
    let mut status = None;
    let mut headers = hyper::HeaderMap::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(code) = parse_curl_status_line(line) {
            status = Some(code);
            headers.clear();
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let Ok(name) = hyper::header::HeaderName::from_bytes(name.trim().as_bytes()) else {
            continue;
        };
        let Ok(value) = hyper::header::HeaderValue::from_str(value.trim()) else {
            continue;
        };
        headers.append(name, value);
    }
    let status = status.context("system curl returned no HTTP status")?;
    Ok((status, headers))
}

async fn fetch_via_system_curl(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    lan_addresses: &[IpAddr],
    ipv4_only: bool,
) -> Result<PolicyHttpResponse> {
    let program = system_curl_program();
    let workdir = std::env::temp_dir().join(format!(
        "spike-macos-curl-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    tokio::fs::create_dir_all(&workdir)
        .await
        .context("create system curl scratch directory")?;
    let header_path = workdir.join("headers");
    let body_path = workdir.join("body");
    let args = macos_system_curl_args(
        url,
        opts,
        lan_addresses,
        ipv4_only,
        &header_path,
        &body_path,
    );
    let output = tokio::process::Command::new(&program)
        .args(&args)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .output()
        .await;
    let result = async {
        let output = output.with_context(|| {
            format!(
                "spawn system curl ({}) for {resource_kind} {safe_url}",
                program.display()
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            if stderr.is_empty() {
                bail!("system curl failed with {} for {safe_url}", output.status);
            }
            bail!("system curl failed for {safe_url}: {stderr}");
        }
        let header_raw = tokio::fs::read_to_string(&header_path)
            .await
            .unwrap_or_default();
        let (status, headers) = parse_curl_dump_headers(&header_raw)?;
        if is_follow_redirect(status) {
            return Ok(PolicyHttpResponse {
                status,
                headers,
                body: Vec::new(),
            });
        }
        if headers
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > opts.max_bytes as u64)
        {
            bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
        }
        let body = tokio::fs::read(&body_path).await.unwrap_or_default();
        if body.len() > opts.max_bytes {
            bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
        }
        Ok(PolicyHttpResponse {
            status,
            headers,
            body,
        })
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&workdir).await;
    result
}

async fn dial_bootstrap_direct(
    host: &str,
    port: u16,
    dial_options: crate::runtime::outbound::DialOptions,
    resolved_addresses: crate::runtime::outbound::ResolvedAddresses,
    resource_kind: &str,
) -> Result<spike_transport::AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect_with_addresses(
        host,
        port,
        dial_options,
        resolved_addresses,
    )
    .await
    .with_context(|| format!("DIRECT bootstrap for {resource_kind} host {host}:{port}"))?;
    Ok(spike_transport::AnyStream::new(stream))
}

#[derive(Debug, Clone, Copy)]
enum PolicyHttpProtocol {
    Http1,
    Http2,
}

async fn wrap_remote_tls(
    stream: spike_transport::AnyStream,
    host: &str,
) -> Result<(spike_transport::AnyStream, PolicyHttpProtocol)> {
    let alpn = [b"h2".to_vec(), b"http/1.1".to_vec()];
    let config =
        crate::runtime::transport::tls::cached_tls_config_alpn(false, None, &alpn, None, false)?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = rustls_pki_types::ServerName::try_from(host.to_string())
        .map_err(|error| anyhow::anyhow!("invalid TLS server name `{host}`: {error}"))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("TLS handshake to {host} over Spike policy"))?;
    let protocol = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => PolicyHttpProtocol::Http2,
        Some(b"http/1.1") | None => PolicyHttpProtocol::Http1,
        Some(protocol) => bail!(
            "remote server negotiated unsupported ALPN `{}`",
            String::from_utf8_lossy(protocol)
        ),
    };
    Ok((spike_transport::AnyStream::new(tls), protocol))
}

fn is_follow_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

async fn bootstrap_host_addresses(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let Ok(addresses) = tokio::net::lookup_host((host, 0)).await else {
        return Vec::new();
    };
    let mut unique = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    unique
}

async fn decode_response_body(
    body: Vec<u8>,
    content_encoding: Option<&str>,
    max_bytes: usize,
    safe_url: &str,
) -> Result<Vec<u8>> {
    let encoding = content_encoding.unwrap_or("identity").trim();
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        return Ok(body);
    }
    if !encoding.eq_ignore_ascii_case("gzip") {
        bail!("{safe_url} uses unsupported content encoding `{encoding}`");
    }
    let safe_url = safe_url.to_string();
    let decompression_url = safe_url.clone();
    let decoded = tokio::task::spawn_blocking(move || {
        let mut decoded = Vec::with_capacity(max_bytes.min(64 * 1024));
        GzDecoder::new(body.as_slice())
            .take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut decoded)
            .with_context(|| format!("decompress {decompression_url}"))?;
        Ok::<_, anyhow::Error>(decoded)
    })
    .await
    .context("gzip decompression task failed")??;
    if decoded.len() > max_bytes {
        bail!("{safe_url} response exceeds {max_bytes} bytes after decompression");
    }
    Ok(decoded)
}

fn regular_file_age(path: &Path) -> Option<Duration> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    SystemTime::now()
        .duration_since(metadata.modified().ok()?)
        .ok()
}

pub fn read_bounded_bytes(path: &Path, max_bytes: usize, reject_symlink: bool) -> Result<Vec<u8>> {
    if reject_symlink {
        let metadata =
            fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("{} is not a regular cache file", path.display());
        }
    }
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut bytes = Vec::with_capacity(max_bytes.min(64 * 1024));
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!("{} exceeds {max_bytes} bytes", path.display());
    }
    Ok(bytes)
}

async fn read_bounded_bytes_async(
    path: &Path,
    max_bytes: usize,
    reject_symlink: bool,
) -> Result<Vec<u8>> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_bounded_bytes(&path, max_bytes, reject_symlink))
        .await
        .context("remote resource reader task failed")?
}

async fn ensure_cache_directory(
    path: &Path,
    generation: Option<Arc<CacheGeneration>>,
) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        // Blocking filesystem work outlives cancellation of the async caller.
        let _generation = generation;
        crate::runtime::directories::ensure_private_directory(&path)
    })
    .await
    .context("remote cache directory task failed")?
}

#[cfg(test)]
fn read_bounded_text(path: &Path, max_bytes: usize, reject_symlink: bool) -> Result<String> {
    let bytes = read_bounded_bytes(path, max_bytes, reject_symlink)?;
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

pub(crate) async fn write_staged_cache_entry(
    generation: &Arc<CacheGeneration>,
    cache_dir: &Path,
    namespace: &str,
    url: &str,
    contents: &[u8],
) -> Result<()> {
    let path = cache_file(cache_dir, namespace, url);
    let parent = path.parent().context("staged cache path has no parent")?;
    ensure_cache_directory(parent, Some(Arc::clone(generation))).await?;
    write_cache_atomic_async(&path, contents, Some(Arc::clone(generation)))
        .await
        .with_context(|| format!("write staged remote cache {}", path.display()))
}

async fn write_cache_atomic_async(
    path: &Path,
    contents: &[u8],
    generation: Option<Arc<CacheGeneration>>,
) -> Result<()> {
    let path = path.to_path_buf();
    let contents = contents.to_vec();
    tokio::task::spawn_blocking(move || {
        let _generation = generation;
        write_cache_atomic(&path, &contents)
    })
    .await
    .context("remote cache writer task failed")?
}

#[cfg(test)]
mod tests;
