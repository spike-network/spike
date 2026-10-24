//! Shared HTTP(S) fetch + disk cache for policy-path / RULE-SET / DOMAIN-SET.

use super::cache_generation::CacheGeneration;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

#[cfg(test)]
use std::cell::RefCell;

const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[cfg(all(test, target_os = "macos"))]
#[path = "remote_traffic_tests.rs"]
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
pub(crate) struct RemoteFetchPolicy {
    routing: Option<RemotePolicyRouting>,
    metrics: Option<Arc<crate::runtime::stats::RuntimeMetrics>>,
    pub(crate) require_cache_writes: bool,
    pub(crate) pinned_cache: bool,
    pub(crate) cache_generation: Option<Arc<CacheGeneration>>,
    /// Network-setting TFO override for bootstrap DIRECT dials. A live runtime
    /// dials through its engine, which already carries the override.
    pub(crate) bootstrap_tfo_override: Option<bool>,
}

#[derive(Clone)]
struct RemotePolicyRouting {
    router: Arc<crate::runtime::router::Router>,
    engine: Arc<crate::runtime::group::PolicyEngine>,
    geoip: Arc<crate::runtime::geoip::GeoDb>,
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

    pub(crate) fn active(
        router: Arc<crate::runtime::router::Router>,
        engine: Arc<crate::runtime::group::PolicyEngine>,
        geoip: Arc<crate::runtime::geoip::GeoDb>,
    ) -> Self {
        Self {
            metrics: Some(engine.runtime_metrics()),
            require_cache_writes: false,
            pinned_cache: false,
            cache_generation: None,
            bootstrap_tfo_override: None,
            routing: Some(RemotePolicyRouting {
                router,
                engine,
                geoip,
            }),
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

pub fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

pub fn resolve_local(base: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub fn redact_remote_url(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return "<invalid-url>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if !matches!(url.path(), "" | "/") {
        url.set_path("/REDACTED");
    }
    if url.query().is_some() {
        url.set_query(Some("REDACTED"));
    }
    url.set_fragment(None);
    url.to_string()
}

/// Remote resource identity shown to operators and control clients.
///
/// Resource sources are configuration data, so retain their complete URL,
/// including path and query parameters. Credential and endpoint redaction use
/// `redact_remote_url` separately at their own security boundaries.
pub fn display_remote_resource(raw: &str) -> String {
    raw.to_string()
}

pub(crate) fn cache_file(cache_dir: &Path, namespace: &str, url: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    let hex = hex::encode(h.finalize());
    cache_dir.join(namespace).join(format!("{hex}.txt"))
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

pub(crate) async fn load_text_with_policy(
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
            .map(|routing| Arc::as_ptr(&routing.engine) as usize),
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
        .is_some_and(|routing| !routing.engine.dial_options().ipv6);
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

    let meta = crate::runtime::router::RequestMeta {
        host: host.to_string(),
        port,
        ip: resolved_ip,
        protocol: Some(protocol.to_string()),
        url: Some(url.as_str().to_string()),
        dns_failed: resolved_ip.is_none() && host.parse::<IpAddr>().is_err(),
        ..Default::default()
    };
    let route = routing.router.match_meta_with_resolved_addresses(
        &meta,
        Some(&routing.geoip),
        resolved_addresses,
    );
    if crate::runtime::general::GeneralSettings::is_reject_policy(&route.policy) {
        bail!(
            "{resource_kind} request to {safe_url} blocked by policy `{}` (rule {})",
            route.policy,
            route.rule_type
        );
    }
    let explanation = routing
        .engine
        .explain_policy(&route.policy, host, protocol)
        .await;
    let bootstrap_error = explanation
        .error
        .as_deref()
        .filter(|error| error.contains("has no members"))
        .map(str::to_string);
    let empty_group = bootstrap_error.is_some();
    let uses_direct = empty_group || route.policy.eq_ignore_ascii_case("DIRECT");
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
                routing.engine.dial_options(),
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
                .engine
                .dial_with_resolution(
                    &classified.selected_policy,
                    host,
                    port,
                    classified.resolved_addresses.clone(),
                    None,
                    None,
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
) -> Result<crate::runtime::stream::AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect_with_addresses(
        host,
        port,
        dial_options,
        resolved_addresses,
    )
    .await
    .with_context(|| format!("DIRECT bootstrap for {resource_kind} host {host}:{port}"))?;
    Ok(crate::runtime::stream::AnyStream::new(stream))
}

#[derive(Debug, Clone, Copy)]
enum PolicyHttpProtocol {
    Http1,
    Http2,
}

async fn wrap_remote_tls(
    stream: crate::runtime::stream::AnyStream,
    host: &str,
) -> Result<(crate::runtime::stream::AnyStream, PolicyHttpProtocol)> {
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
    Ok((crate::runtime::stream::AnyStream::new(tls), protocol))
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

pub(crate) fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    reject_symlink: bool,
) -> Result<Vec<u8>> {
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

pub(crate) fn write_cache_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("cache path has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("cache path has no valid file name")?;
    let temp_prefix = format!(".{name}.");
    let _ = crate::atomic_file::cleanup_stale_temps(parent, &temp_prefix, ".tmp");
    let temporary = parent.join(format!(
        "{temp_prefix}{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
            .with_context(|| format!("replace cache {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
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
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn rule_resource_budget_is_larger_without_relaxing_other_resource_types() {
        let root = temp_dir("mock-large-ruleset");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("mock-list");
        fs::write(&path, "x".repeat(DEFAULT_MAX_BYTES + 1)).unwrap();
        let options = RemoteCacheOptions::default();
        let policy = RemoteFetchPolicy::default();
        for (kind, allowed) in [("ruleset", true), ("script", false), ("include", false)] {
            assert_eq!(
                load_text_with_policy(
                    "mock-list",
                    &root,
                    kind,
                    kind,
                    Duration::MAX,
                    &options,
                    &policy
                )
                .await
                .is_ok(),
                allowed
            );
        }
        let options = RemoteCacheOptions {
            max_bytes: 10,
            ..options
        };
        assert!(
            load_text_with_policy(
                "mock-list",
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
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancelled_cache_writes_keep_staging_owned_until_blocking_io_finishes() {
        struct Root(PathBuf);
        impl Drop for Root {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = Root(temp_dir("cancelled-generation"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            for create_directory in [true, false] {
                let generation = Arc::new(CacheGeneration::begin(&root.0).await.unwrap());
                let weak = Arc::downgrade(&generation);
                let directory = generation.directory().to_path_buf();
                let target = if create_directory {
                    directory.join("include")
                } else {
                    directory.join("body.txt")
                };
                let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                });
                entered_rx.await.unwrap();
                let mut operation: std::pin::Pin<
                    Box<dyn std::future::Future<Output = Result<()>>>,
                > = if create_directory {
                    Box::pin(ensure_cache_directory(
                        &target,
                        Some(Arc::clone(&generation)),
                    ))
                } else {
                    Box::pin(write_cache_atomic_async(
                        &target,
                        b"candidate",
                        Some(Arc::clone(&generation)),
                    ))
                };
                // Poll through spawn_blocking, then cancel while the only
                // blocking worker is occupied. Its queued write must own staging.
                assert!(futures_util::poll!(operation.as_mut()).is_pending());
                drop(operation);
                drop(generation);
                assert!(weak.upgrade().is_some());
                assert!(directory.exists());
                release_tx.send(()).unwrap();
                blocker.await.unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                while weak.upgrade().is_some() || directory.exists() {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(
                    !directory.exists(),
                    "cancelled I/O recreated discarded staging"
                );
            }
        });
    }

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-remote-cache-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn remote_url_policy_requires_https_or_private_http() {
        let check = |url| validate_remote_url(url, "include");
        assert!(check("https://example.com/list").is_ok());
        assert!(check("http://127.0.0.1/list").is_ok());
        assert!(check("http://10.0.0.2/list").is_ok());
        assert!(check("http://[::1]/list").is_ok());
        assert!(check("http://example.com/list").is_err());
        assert!(check("http://169.254.169.254/latest").is_err());
        assert!(check("https://user:pass@example.com/list").is_err());
        assert!(check("https://example.com/list#fragment").is_err());
    }

    #[test]
    fn rule_sets_accept_public_http_but_not_metadata_hosts() {
        for kind in ["ruleset", "policy-path"] {
            let check = |url| validate_remote_url(url, kind);
            assert!(check("http://example.com/list").is_ok());
            assert!(check("http://192.0.2.10/list").is_ok());
            assert!(check("http://10.0.0.2/list").is_ok());
            assert!(check("http://169.254.169.254/latest").is_err());
            assert!(check("http://user:pass@example.com/list").is_err());
            assert!(check("ftp://example.com/list").is_err());
        }
        for kind in ["include", "script", "module", "managed-profile"] {
            assert!(validate_remote_url("http://example.com/list", kind).is_err());
        }
    }

    #[test]
    fn remote_url_redaction_hides_credentials_and_query() {
        let display =
            redact_remote_url("https://user:pass@example.com/subscription-secret?token=secret");
        assert!(!display.contains("user"));
        assert!(!display.contains("pass"));
        assert!(!display.contains("secret"));
        assert!(display.contains("example.com"));
        assert_eq!(display, "https://example.com/REDACTED?REDACTED");
        assert!(!display.contains('%'));
    }

    #[test]
    fn resource_display_preserves_path_and_query() {
        let source = "https://provider.example.test/private/list?token=resource-identity";
        assert_eq!(display_remote_resource(source), source);
    }

    #[test]
    fn policy_name_display_keeps_emoji_variation_selectors() {
        let name = "🏘️ Home";
        assert!(
            format!("{name:?}").contains("\\u{fe0f}"),
            "Debug escapes U+FE0F and must not be used for policy log fields"
        );
        assert_eq!(name.to_string(), name);
        assert!(
            !name.contains("\\u{"),
            "Display must keep emoji presentation selectors intact"
        );
    }

    #[tokio::test]
    async fn redirects_are_matched_against_the_active_policy() {
        let first = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let first_port = first.local_addr().unwrap().port();
        let blocked = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let blocked_port = blocked.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = first.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{blocked_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let profile = crate::profile::parse_str(
            "[Rule]\nDOMAIN,localhost,REJECT\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("redirect-policy"),
            cache_writes: false,
            allow_stale_on_error: false,
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{first_port}/start");

        let error = load_text_with_policy(
            &url,
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap_err();

        assert!(format!("{error:#}").contains("blocked by policy `REJECT`"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), blocked.accept())
                .await
                .is_err()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn active_policy_can_fetch_through_a_proxy_leaf() {
        let proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let target_port = 54321;
        let proxy_server = tokio::spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut handshake = Vec::new();
            loop {
                let mut chunk = [0_u8; 1024];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                handshake.extend_from_slice(&chunk[..read]);
                if handshake.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let handshake = String::from_utf8(handshake).unwrap();
            assert!(handshake.starts_with(&format!("CONNECT 127.0.0.1:{target_port} ")));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();

            let mut request = Vec::new();
            loop {
                let mut chunk = [0_u8; 1024];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(request)
                    .unwrap()
                    .starts_with("GET /provider ")
            );
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nvia-proxy",
                )
                .await
                .unwrap();
        });
        let profile = crate::profile::parse_str(
            &format!(
                "[Proxy]\nFetch Proxy = http, 127.0.0.1, {proxy_port}\n[Rule]\nFINAL,Fetch Proxy\n"
            ),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("proxy-policy"),
            cache_writes: false,
            allow_stale_on_error: false,
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{target_port}/provider");

        let (text, _) = load_text_with_policy(
            &url,
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap();

        assert_eq!(text, "via-proxy");
        proxy_server.await.unwrap();
    }

    #[tokio::test]
    async fn policy_path_refresh_uses_its_current_active_group() {
        let proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let unused_target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let target_port = unused_target.local_addr().unwrap().port();
        drop(unused_target);
        let proxy_server = tokio::spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut handshake = Vec::new();
            loop {
                let mut chunk = [0_u8; 1024];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                handshake.extend_from_slice(&chunk[..read]);
                if handshake.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(handshake)
                    .unwrap()
                    .starts_with(&format!("CONNECT 127.0.0.1:{target_port} "))
            );
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();

            let mut request = Vec::new();
            loop {
                let mut chunk = [0_u8; 1024];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(request)
                    .unwrap()
                    .starts_with("GET /provider ")
            );
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nvia-current-group",
                )
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{target_port}/provider");
        let profile = crate::profile::parse_str(
            &format!(
                "[Proxy]\nFetch Proxy = http, 127.0.0.1, {proxy_port}\n\
                 [Proxy Group]\nRemote = select, Fetch Proxy, policy-path={url}\n\
                 [Rule]\nFINAL,Remote\n"
            ),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("current-group-policy-path"),
            cache_writes: false,
            allow_stale_on_error: false,
            timeout: Duration::from_secs(2),
            ..Default::default()
        };

        let (text, _) = load_text_with_policy(
            &url,
            Path::new("."),
            "test",
            "policy-path",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap();

        assert_eq!(text, "via-current-group");
        proxy_server.await.unwrap();
    }

    #[tokio::test]
    async fn unreachable_proxy_policy_does_not_fall_back_to_direct() {
        let dead_proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let proxy_port = dead_proxy.local_addr().unwrap().port();
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let target_port = target.local_addr().unwrap().port();
        drop(dead_proxy);
        let profile = crate::profile::parse_str(
            &format!(
                "[Proxy]\nDead Proxy = http, 127.0.0.1, {proxy_port}\n[Rule]\nFINAL,Dead Proxy\n"
            ),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("no-direct-fallback"),
            cache_writes: false,
            allow_stale_on_error: false,
            timeout: Duration::from_secs(1),
            ..Default::default()
        };

        load_text_with_policy(
            &format!("http://127.0.0.1:{target_port}/provider"),
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap_err();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn empty_provider_group_uses_direct_bootstrap() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbootstrap",
                )
                .await
                .unwrap();
        });
        let profile = crate::profile::parse_str(
            "[Proxy Group]\nRemote = select, policy-path=http://127.0.0.1:9/policies\n[Rule]\nFINAL,Remote\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("empty-group-bootstrap"),
            cache_writes: false,
            allow_stale_on_error: false,
            ..Default::default()
        };

        let (text, _) = load_text_with_policy(
            &format!("http://127.0.0.1:{port}/provider"),
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap();

        assert_eq!(text, "bootstrap");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cold_start_bootstrap_dials_with_the_network_tfo_override() {
        for forced in [None, Some(true), Some(false)] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await;
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbootstrap",
                    )
                    .await
                    .unwrap();
            });
            let mut fetch_policy =
                RemoteFetchPolicy::bootstrap(crate::runtime::stats::RuntimeMetrics::new());
            fetch_policy.bootstrap_tfo_override = forced;
            let options = fetch_policy.bootstrap_dial_options(Duration::from_secs(3));
            assert_eq!(options.tfo_override, forced);
            assert!(options.ipv6 && options.read_etc_hosts);
            let opts = RemoteCacheOptions {
                cache_dir: temp_dir("bootstrap-tfo"),
                cache_writes: false,
                allow_stale_on_error: false,
                ..Default::default()
            };

            let (text, _) = load_text_with_policy(
                &format!("http://127.0.0.1:{port}/provider"),
                Path::new("."),
                "test",
                "test",
                Duration::ZERO,
                &opts,
                &fetch_policy,
            )
            .await
            .unwrap();

            assert_eq!(text, "bootstrap", "override {forced:?}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn gzip_body_is_decoded_and_bounded() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"provider-data").unwrap();
        let compressed = encoder.finish().unwrap();

        assert_eq!(
            decode_response_body(compressed.clone(), Some("gzip"), 13, "test")
                .await
                .unwrap(),
            b"provider-data"
        );
        assert!(
            decode_response_body(compressed, Some("gzip"), 12, "test")
                .await
                .unwrap_err()
                .to_string()
                .contains("after decompression")
        );
    }

    #[tokio::test]
    async fn network_failure_uses_bounded_stale_cache() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}/list");
        let cache_dir = temp_dir("stale");
        let cache_path = cache_file(&cache_dir, "test", &url);
        fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        write_cache_atomic(&cache_path, b"stale-safe").unwrap();
        let opts = RemoteCacheOptions {
            cache_dir,
            force_refresh: true,
            timeout: Duration::from_millis(200),
            max_bytes: 32,
            ..Default::default()
        };

        let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "stale-safe");
        assert_eq!(path, cache_path);

        let strict = RemoteCacheOptions {
            allow_stale_on_error: false,
            ..opts
        };
        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &strict)
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("stale-safe"));
    }

    #[tokio::test]
    async fn cache_only_reads_stale_data_without_connecting() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/list");
        let cache_dir = temp_dir("cache-only");
        let cache_path = cache_file(&cache_dir, "test", &url);
        fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        write_cache_atomic(&cache_path, b"cached-safe").unwrap();
        let opts = RemoteCacheOptions {
            cache_dir,
            cache_only: true,
            force_refresh: true,
            max_bytes: 32,
            ..Default::default()
        };

        let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "cached-safe");
        assert_eq!(path, cache_path);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );

        fs::remove_file(&cache_path).unwrap();
        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("no usable cached remote resource"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn preferred_stale_cache_returns_before_network_revalidation() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/list");
        let cache_dir = temp_dir("prefer-stale");
        let cache_path = cache_file(&cache_dir, "test", &url);
        fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        write_cache_atomic(&cache_path, b"stale-safe").unwrap();
        let opts = RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            prefer_stale_cache: true,
            max_bytes: 32,
            ..Default::default()
        };

        let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "stale-safe");
        assert_eq!(path, cache_path);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        fs::remove_dir_all(cache_dir).unwrap();
    }

    #[tokio::test]
    async fn no_store_fetch_does_not_create_or_replace_cache() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ncandidate",
                )
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/preview");
        let cache_dir = temp_dir("no-store");
        let opts = RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            cache_writes: false,
            ..Default::default()
        };

        let (text, cache_path) = load_text(&url, Path::new("."), "preview", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "candidate");
        assert!(!cache_path.exists());
        assert!(!cache_dir.exists());
        server.await.unwrap();
    }

    #[test]
    fn missing_cache_is_due_for_immediate_refresh() {
        let cache_dir = temp_dir("missing-refresh");
        assert_eq!(
            next_refresh_after(
                &cache_dir,
                "test",
                "https://example.test/list",
                Duration::from_secs(3600),
            ),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn oversized_remote_body_is_rejected_before_caching() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                )
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/large");
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("large"),
            max_bytes: 8,
            ..Default::default()
        };

        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("response exceeds 8 bytes"));
        server.await.unwrap();
    }

    #[test]
    fn cache_replacement_is_atomic_and_bounded() {
        let dir = temp_dir("atomic");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.txt");
        fs::write(&path, "old").unwrap();
        write_cache_atomic(&path, b"new").unwrap();
        assert_eq!(read_bounded_text(&path, 3, true).unwrap(), "new");
        assert!(read_bounded_text(&path, 2, true).is_err());
    }

    #[test]
    fn identical_remote_fetches_share_one_live_flight() {
        let key = RemoteFetchFlightKey {
            cache_path: PathBuf::from("/tmp/spike-example-cache"),
            resource_kind: "ruleset".into(),
            timeout: Duration::from_secs(1),
            user_agent: "spike-test".into(),
            max_bytes: 1024,
            cache_writes: true,
            redact_resource_urls: false,
            require_cache_writes: false,
            policy_engine: None,
            traffic_owner: None,
        };
        let first = remote_fetch_flight(&key);
        let second = remote_fetch_flight(&key);
        assert!(Arc::ptr_eq(&first, &second));

        let mut different = key.clone();
        different.max_bytes += 1;
        assert!(!Arc::ptr_eq(&first, &remote_fetch_flight(&different)));
        different = key.clone();
        different.traffic_owner = Some(1);
        assert!(!Arc::ptr_eq(&first, &remote_fetch_flight(&different)));
    }

    struct MacosLanCurlGuard;

    impl Drop for MacosLanCurlGuard {
        fn drop(&mut self) {
            MACOS_LAN_CURL_TEST_HOOKS
                .with(|hooks| *hooks.borrow_mut() = MacosLanCurlTestHooks::default());
        }
    }

    fn enable_macos_lan_curl_test(
        program: Option<PathBuf>,
        fail_native: bool,
    ) -> MacosLanCurlGuard {
        MACOS_LAN_CURL_TEST_HOOKS.with(|hooks| {
            *hooks.borrow_mut() = MacosLanCurlTestHooks {
                treat_as_macos: true,
                fail_native,
                program,
            };
        });
        MacosLanCurlGuard
    }

    fn write_fake_curl(dir: &Path, body: &str, marker: &Path) -> PathBuf {
        let path = dir.join("fake-curl");
        let script = format!(
            r#"#!/bin/sh
printf invoked > '{marker}'
header=""
output=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dump-header) header=$2; shift 2 ;;
    --output) output=$2; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$header" ] && printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len}\r\n\r\n' > "$header"
[ -n "$output" ] && printf '%s' '{body}' > "$output"
"#,
            marker = marker.display(),
            len = body.len(),
            body = body
        );
        fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).unwrap();
        }
        path
    }

    #[test]
    fn lan_curl_fallback_is_macos_direct_and_private_only() {
        let lan: IpAddr = "10.0.0.10".parse().unwrap();
        let public: IpAddr = "203.0.113.10".parse().unwrap();
        let metadata: IpAddr = "169.254.169.254".parse().unwrap();
        let cgnat: IpAddr = "100.64.1.2".parse().unwrap();

        assert!(is_macos_lan_fetch_address(lan));
        assert!(is_macos_lan_fetch_address("127.0.0.1".parse().unwrap()));
        assert!(is_macos_lan_fetch_address(cgnat));
        assert!(is_macos_lan_fetch_address("fd00::1".parse().unwrap()));
        assert!(!is_macos_lan_fetch_address(public));
        assert!(!is_macos_lan_fetch_address(metadata));

        assert!(macos_lan_curl_fallback_eligible(true, true, &[lan]));
        assert!(!macos_lan_curl_fallback_eligible(false, true, &[lan]));
        assert!(!macos_lan_curl_fallback_eligible(true, false, &[lan]));
        assert!(!macos_lan_curl_fallback_eligible(true, true, &[public]));
        assert!(!macos_lan_curl_fallback_eligible(true, true, &[metadata]));
        assert!(macos_lan_curl_fallback_eligible(true, true, &[cgnat]));
    }

    fn macos_lan_curl_fallback_eligible(
        is_macos: bool,
        uses_direct: bool,
        addresses: &[IpAddr],
    ) -> bool {
        is_macos && uses_direct && addresses.iter().copied().any(is_macos_lan_fetch_address)
    }

    #[test]
    fn system_curl_args_disable_proxy_and_pin_lan_resolve() {
        let url = reqwest::Url::parse("https://provider.example.test/list?token=secret").unwrap();
        let opts = RemoteCacheOptions {
            user_agent: "spike-test".into(),
            timeout: Duration::from_millis(1500),
            max_bytes: 4096,
            ..Default::default()
        };
        let args = macos_system_curl_args(
            &url,
            &opts,
            &["10.0.0.10".parse().unwrap()],
            true,
            Path::new("/tmp/headers"),
            Path::new("/tmp/body"),
        );
        assert!(args.windows(2).any(|pair| pair == ["--noproxy", "*"]));
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--proxy" && pair[1].is_empty())
        );
        assert!(
            args.windows(2)
                .any(|pair| { pair == ["--resolve", "provider.example.test:443:10.0.0.10"] })
        );
        assert!(args.windows(2).any(|pair| pair == ["--url", url.as_str()]));
        assert!(args.contains(&"--ipv4".to_string()));
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(
            !args
                .iter()
                .any(|arg| arg.contains("token=secret") && arg != url.as_str())
        );
    }

    #[test]
    fn curl_dump_headers_parse_last_http_block() {
        let (status, headers) = parse_curl_dump_headers(
            "HTTP/1.1 301 Moved\r\nLocation: /old\r\n\r\nHTTP/2 200\r\nContent-Type: text/plain\r\n\r\n",
        )
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(hyper::header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        assert!(headers.get(hyper::header::LOCATION).is_none());
    }

    // The fake curl is a shell script.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn macos_lan_direct_fetch_retries_with_system_curl() {
        let dir = temp_dir("macos-curl-ok");
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("invoked");
        let fake = write_fake_curl(&dir, "via-curl", &marker);
        let _guard = enable_macos_lan_curl_test(Some(fake), true);
        let url = "http://127.0.0.1:9/list";
        let opts = RemoteCacheOptions {
            cache_dir: dir.join("cache"),
            cache_writes: false,
            allow_stale_on_error: false,
            timeout: Duration::from_secs(2),
            ..Default::default()
        };

        let (text, _) = load_text(url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "via-curl");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "invoked");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn macos_lan_proxy_fetch_does_not_retry_with_system_curl() {
        let dir = temp_dir("macos-curl-no-bypass");
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("invoked");
        let fake = write_fake_curl(&dir, "via-curl", &marker);
        let _guard = enable_macos_lan_curl_test(Some(fake), true);
        let profile = crate::profile::parse_str(
            "[Proxy]\nDead Proxy = http, 127.0.0.1, 9\n[Rule]\nFINAL,Dead Proxy\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let fetch_policy = RemoteFetchPolicy::active(
            Arc::new(crate::runtime::router::Router::from_profile(
                &profile,
                PathBuf::from("."),
            )),
            crate::runtime::group::PolicyEngine::new(
                crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
            ),
            crate::runtime::geoip::GeoDb::empty(),
        );
        let opts = RemoteCacheOptions {
            cache_dir: dir.join("cache"),
            cache_writes: false,
            allow_stale_on_error: false,
            timeout: Duration::from_secs(1),
            ..Default::default()
        };

        load_text_with_policy(
            "http://127.0.0.1:9/provider",
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap_err();
        assert!(!marker.exists());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_system_curl_fetches_loopback_http() {
        if !Path::new(MACOS_SYSTEM_CURL).is_file() {
            return;
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfrom-curl",
                )
                .await
                .unwrap();
        });
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{port}/provider")).unwrap();
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("macos-real-curl"),
            cache_writes: false,
            timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let response = fetch_via_system_curl(
            &url,
            "http://127.0.0.1/REDACTED",
            "test",
            &opts,
            &["127.0.0.1".parse().unwrap()],
            false,
        )
        .await
        .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body, b"from-curl");
        server.await.unwrap();
    }
}
