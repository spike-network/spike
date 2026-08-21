//! Shared HTTP(S) fetch + disk cache for policy-path / RULE-SET / DOMAIN-SET.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct RemoteFetchFlightKey {
    cache_path: PathBuf,
    resource_kind: String,
    timeout: Duration,
    user_agent: String,
    max_bytes: usize,
    cache_writes: bool,
    policy_engine: Option<usize>,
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
    pub(crate) fn active(
        router: Arc<crate::runtime::router::Router>,
        engine: Arc<crate::runtime::group::PolicyEngine>,
        geoip: Arc<crate::runtime::geoip::GeoDb>,
    ) -> Self {
        Self {
            routing: Some(RemotePolicyRouting {
                router,
                engine,
                geoip,
            }),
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
    /// Permit a failed network fetch to return an older validated cache file.
    pub allow_stale_on_error: bool,
    pub timeout: Duration,
    pub user_agent: String,
    pub max_bytes: usize,
}

impl Default for RemoteCacheOptions {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_root().join("remote"),
            force_refresh: false,
            cache_writes: true,
            cache_only: false,
            allow_stale_on_error: true,
            timeout: Duration::from_secs(30),
            user_agent: format!("spike/{}", env!("CARGO_PKG_VERSION")),
            max_bytes: DEFAULT_MAX_BYTES,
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

pub(crate) async fn load_bytes_with_policy(
    path_or_url: &str,
    base_dir: &Path,
    namespace: &str,
    resource_kind: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(Vec<u8>, PathBuf)> {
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
    let parsed_url = validate_remote_url(url)?;
    let safe_url = redact_remote_url(url);
    let cache_path = cache_file(&opts.cache_dir, namespace, url);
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
    let mut cache_writable = opts.cache_writes;
    if cache_writable
        && let Some(parent) = cache_path.parent()
        && let Err(error) = ensure_cache_directory(parent).await
    {
        cache_writable = false;
        warn!(error = %error, path = %parent.display(), "failed to create remote cache directory");
    }

    if !opts.force_refresh
        && let Some(age) = regular_file_age(&cache_path)
        && age < update_interval
    {
        match read_bounded_bytes_async(&cache_path, opts.max_bytes, true).await {
            Ok(bytes) => {
                debug!(url = %safe_url, age_secs = age.as_secs(), resource = resource_kind, "remote cache hit");
                return Ok((bytes, cache_path));
            }
            Err(error) => {
                warn!(url = %safe_url, error = %error, "fresh remote cache is unusable; refetching");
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
        policy_engine: fetch_policy
            .routing
            .as_ref()
            .map(|routing| Arc::as_ptr(&routing.engine) as usize),
    };
    let flight = remote_fetch_flight(&flight_key);
    let shared = flight
        .result
        .get_or_init(|| async {
            match fetch_remote_bytes(parsed_url, resource_kind, opts, fetch_policy).await {
                Ok(bytes) => {
                    if cache_writable
                        && let Err(error) = write_cache_atomic_async(&cache_path, &bytes).await
                    {
                        warn!(error = %error, path = %cache_path.display(), "failed to replace remote cache");
                    }
                    SharedRemoteFetch::Success(Arc::new(bytes))
                }
                Err(error) => SharedRemoteFetch::Failure(Arc::from(format!("{error:#}"))),
            }
        })
        .await;
    match shared {
        SharedRemoteFetch::Success(bytes) => {
            let bytes = bytes.as_ref().clone();
            Ok((bytes, cache_path))
        }
        SharedRemoteFetch::Failure(fetch_error) => {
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
    regular_file_age(&cache_file(cache_dir, namespace, url))
        .map(|age| update_interval.saturating_sub(age))
        .unwrap_or(Duration::ZERO)
}

/// Unix mtime of a remote cache entry, if a regular file exists.
pub(crate) fn cache_mtime_unix(cache_dir: &Path, namespace: &str, url: &str) -> Option<u64> {
    file_mtime_unix(&cache_file(cache_dir, namespace, url))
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
    let path = cache_file(cache_dir, namespace, url);
    let file = match fs::OpenOptions::new().write(true).open(&path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    file.set_modified(SystemTime::now()).is_ok()
}

fn validate_remote_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).context("invalid remote URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("remote URL userinfo is not allowed");
    }
    if url.fragment().is_some() {
        bail!("remote URL fragments are not allowed");
    }
    if !remote_url_allowed(&url) {
        bail!(
            "insecure public HTTP remote URL is not allowed: {}",
            redact_remote_url(raw)
        );
    }
    Ok(url)
}

fn remote_url_allowed(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some_and(|h| !is_dangerous_host(h)),
        "http" => url.host_str().is_some_and(is_local_http_host),
        _ => false,
    }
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
    let url = validate_remote_url(raw_url)?;
    fetch_remote_bytes(url, resource_kind, opts, fetch_policy).await
}

async fn fetch_remote_bytes(
    url: reqwest::Url,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<u8>> {
    tokio::time::timeout(
        opts.timeout,
        fetch_remote_bytes_inner(url, resource_kind, opts, fetch_policy),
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
        let safe_url = redact_remote_url(url.as_str());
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
            url = validate_remote_url(next.as_str())?;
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

async fn fetch_once(
    url: &reqwest::Url,
    safe_url: &str,
    resource_kind: &str,
    opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<PolicyHttpResponse> {
    let scheme = url.scheme();
    let host = url.host_str().context("remote URL has no host")?;
    let port = url
        .port_or_known_default()
        .context("remote URL has no port")?;
    let mut resolved_addresses = bootstrap_host_addresses(host).await;
    if fetch_policy
        .routing
        .as_ref()
        .is_some_and(|routing| !routing.engine.dial_options().ipv6)
    {
        resolved_addresses.retain(IpAddr::is_ipv4);
    }
    let resolved_ip = resolved_addresses.first().copied();
    let resolved_addresses =
        crate::runtime::outbound::ResolvedAddresses::resolved(resolved_addresses);
    let protocol = if scheme == "https" { "HTTPS" } else { "HTTP" };

    let (stream, selected_policy, matched_rule) = if let Some(routing) = &fetch_policy.routing {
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
            resolved_addresses.clone(),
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
            .filter(|error| error.contains("has no members"));
        // policy-path refresh must not dial through the group that owns that
        // path (or it will CONNECT via its own imported members in a loop).
        let self_referential_policy_path = resource_kind == "policy-path"
            && policy_path_fetch_is_self_referential(routing, &route.policy, url.as_str());
        if let Some(error) = bootstrap_error {
            warn!(
                url = safe_url,
                resource = resource_kind,
                policy = %route.policy,
                error,
                "remote resource policy is not bootstrapped; falling back to Spike DIRECT"
            );
            let stream = dial_bootstrap_direct(
                host,
                port,
                routing.engine.dial_options(),
                route.resolved_addresses,
                resource_kind,
            )
            .await?;
            (stream, "DIRECT".to_string(), route.rule_type)
        } else if self_referential_policy_path {
            warn!(
                url = safe_url,
                resource = resource_kind,
                policy = %route.policy,
                "policy-path fetch matched its own group; falling back to Spike DIRECT"
            );
            let stream = dial_bootstrap_direct(
                host,
                port,
                routing.engine.dial_options(),
                route.resolved_addresses,
                resource_kind,
            )
            .await?;
            (stream, "DIRECT".to_string(), route.rule_type)
        } else {
            let stream = routing
                .engine
                .dial_with_resolution(
                    &route.policy,
                    host,
                    port,
                    route.resolved_addresses,
                    None,
                    None,
                )
                .await
                .with_context(|| {
                    format!(
                        "dial {resource_kind} host {host}:{port} via policy `{}`",
                        route.policy
                    )
                })?;
            (stream, route.policy, route.rule_type)
        }
    } else {
        let stream = dial_bootstrap_direct(
            host,
            port,
            crate::runtime::outbound::DialOptions {
                ipv6: true,
                read_etc_hosts: true,
                timeout: opts.timeout,
                ..crate::runtime::outbound::DialOptions::default()
            },
            resolved_addresses,
            resource_kind,
        )
        .await?;
        (stream, "DIRECT".to_string(), "BOOTSTRAP".to_string())
    };

    let final_node = stream
        .outbound_route()
        .map(|route| route.node.as_str())
        .unwrap_or(selected_policy.as_str());
    let policy_chain = stream
        .outbound_route()
        .map(|route| route.policy_chain.join(" -> "))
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
            tokio::spawn(async move {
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
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .context("remote resource HTTP/2 handshake")?;
            tokio::spawn(async move {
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

/// True when routing a policy-path fetch through `policy_name` would depend on
/// that same policy-path (chicken-and-egg / self-CONNECT loop).
fn policy_path_fetch_is_self_referential(
    routing: &RemotePolicyRouting,
    policy_name: &str,
    fetch_url: &str,
) -> bool {
    let Some(group) = routing.engine.table().find_group(policy_name) else {
        return false;
    };
    let Some(path) = group.policy_path.as_deref() else {
        return false;
    };
    if !looks_like_url(path) {
        return false;
    }
    policy_path_urls_match(path, fetch_url)
}

fn policy_path_urls_match(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let Ok(left) = reqwest::Url::parse(left) else {
        return left.eq_ignore_ascii_case(right);
    };
    let Ok(right) = reqwest::Url::parse(right) else {
        return false;
    };
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
        && left.path() == right.path()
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
        crate::runtime::outbound::trojan::cached_tls_config_alpn(false, None, &alpn, None, false)?;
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

fn read_bounded_bytes(path: &Path, max_bytes: usize, reject_symlink: bool) -> Result<Vec<u8>> {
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

async fn ensure_cache_directory(path: &Path) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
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

fn write_cache_atomic(path: &Path, contents: &[u8]) -> Result<()> {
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

async fn write_cache_atomic_async(path: &Path, contents: &[u8]) -> Result<()> {
    let path = path.to_path_buf();
    let contents = contents.to_vec();
    tokio::task::spawn_blocking(move || write_cache_atomic(&path, &contents))
        .await
        .context("remote cache writer task failed")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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
        assert!(validate_remote_url("https://example.com/list").is_ok());
        assert!(validate_remote_url("http://127.0.0.1/list").is_ok());
        assert!(validate_remote_url("http://10.0.0.2/list").is_ok());
        assert!(validate_remote_url("http://[::1]/list").is_ok());
        assert!(validate_remote_url("http://example.com/list").is_err());
        assert!(validate_remote_url("http://169.254.169.254/latest").is_err());
        assert!(validate_remote_url("https://user:pass@example.com/list").is_err());
        assert!(validate_remote_url("https://example.com/list#fragment").is_err());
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
            policy_engine: None,
        };
        let first = remote_fetch_flight(&key);
        let second = remote_fetch_flight(&key);
        assert!(Arc::ptr_eq(&first, &second));

        let mut different = key.clone();
        different.max_bytes += 1;
        assert!(!Arc::ptr_eq(&first, &remote_fetch_flight(&different)));
    }
}
