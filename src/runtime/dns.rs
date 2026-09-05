//! DNS resolution: UDP, persistent TCP, DoH, DoH3, DoT, DoQ, policies, optional hijack listener.
//!
//! Resolve order:
//! 1. Literal IP
//! 2. `[Host]` static A/AAAA
//! 3. `/etc/hosts` when enabled
//! 4. Per-domain `server:` from `[Host]`
//! 5. System resolver for simple hostnames and `.local`
//! 6. Encrypted DNS (DoH / DoH3 / DoT / DoQ) when configured
//! 7. Plain `dns-server=` UDP (only when encrypted DNS is not configured)
//! 8. System resolver (only when encrypted DNS is not configured)
//!
//! `always-real-ip`: hosts that must never use fake-IP answers (hijack path).
//! `hijack-dns`: serve UDP/TCP DNS and intercept matching captured flows.

mod cache;
mod config;
mod resolver;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use cache::bench as cache_bench;

use cache::*;
use config::*;
#[allow(unused_imports)] // Preserve the existing `runtime::dns` API surface.
pub use config::{DnsConfig, DnsFallbackUpstream, EncryptedUpstream, parse_encrypted_list};
#[allow(unused_imports)] // Preserve crate-local paths used by sibling runtime modules.
pub(crate) use config::{DnsHijackRule, HostMapping, has_wildcard_hijack_binds};
pub use resolver::DnsResolver;

use crate::profile::{
    Entry, ExpandOptions, Profile, Severity, expand_set_reference, host_set_reference,
};
use crate::runtime::DEFAULT_UDP_SESSION_IDLE_TIMEOUT;
use crate::runtime::capture::tproxy::TproxyUdpReplyPool;
#[cfg(target_os = "linux")]
use crate::runtime::capture::tproxy::{
    recv_tproxy_udp, send_udp_reply_from, set_bool_socket_option,
};
use crate::runtime::control::client::ControlDnsStep;
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::general::{GeneralSettings, HostList};
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::outbound::quic_session::SessionCache;
use crate::runtime::outbound::quinn_datagram::PolicyUdpSocket;
use crate::runtime::outbound::{DialOptions, ResolvedAddresses, tcp_connect_with_addresses};
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::state::{FakeIpStore, PersistedFakeIpLease};
use crate::runtime::stream::AnyStream;
use crate::runtime::udp_relay::open_policy_datagram;
use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tracing::{Instrument, debug, info, warn};

const DEFAULT_TTL: Duration = Duration::from_secs(300);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_FAMILY_RESPONSE_GRACE: Duration = Duration::from_millis(500);
const MAX_DNS_CACHE_ENTRIES: usize = 4096;
const MAX_FAKE_IP_ENTRIES: usize = 65_536;
const MAX_REAL_IP_MAPPINGS: usize = 8192;
const FAKE_IP_LEASE: Duration = Duration::from_secs(60 * 60);
const REAL_IP_MAPPING_TTL: Duration = Duration::from_secs(60);
const LEGACY_FAKE_IP_RANGE_START: u32 = 0xC6_12_00_02; // 198.18.0.2
const FAKE_IP_RANGE_START: u32 = 0xC6_12_01_01; // 198.18.1.1
const FAKE_IPV6_RANGE_START: u128 = 0xfd00_6152_0000_0000_0000_0000_0000_0002;
const FAKE_IPV6_RANGE_END: u128 = 0xfd00_6152_0000_0000_0000_0000_ffff_ffff;
const FAKE_IP_RANGE_END: u32 = 0xC6_13_FF_FE; // 198.19.255.254
pub(crate) const MAX_HIJACK_INFLIGHT: usize = 256;
const MAX_DNS_MESSAGE_SIZE: usize = u16::MAX as usize;
const MAX_UDP_DNS_PAYLOAD: usize = 4096;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HOST_ALIAS_DEPTH: usize = 16;
static NEXT_DNS_RESOLVER_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one resolver instance and the current lifetime of its real-IP
/// cache. Consumers with auxiliary negative caches use this token so a flush
/// or runtime reload invalidates their entries immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsCacheToken {
    resolver_id: u64,
    epoch: u64,
}

pub(crate) struct DnsQueryDiagnostic {
    pub name: String,
    pub source: String,
    pub cached: bool,
    pub addresses: Vec<IpAddr>,
    pub steps: Vec<ControlDnsStep>,
}

pub(crate) struct DnsCacheDumpEntry {
    pub domain: String,
    pub address: Vec<String>,
    pub expires_in: u64,
}

pub(crate) struct DnsFlushResult {
    pub cache_entries_removed: usize,
    pub fake_ip_entries_removed: usize,
    pub real_ip_mappings_removed: usize,
}

pub(crate) struct DnsMetricsSnapshot {
    pub cache_entries: usize,
    pub stale_cache_entries: usize,
    pub refreshing_entries: usize,
    pub refresh_successes_total: u64,
    pub refresh_failures_total: u64,
    pub fake_ip_entries: usize,
    pub real_ip_mappings: usize,
}

pub(crate) struct TransparentDnsTarget {
    pub host: String,
    pub ip: Option<IpAddr>,
}

const MAX_DISTINCT_UPSTREAM_FLIGHTS: usize = 256;

struct RealResolution {
    ips: Vec<IpAddr>,
    source: &'static str,
    cached: bool,
    upstream_failed: bool,
    steps: Vec<ControlDnsStep>,
}

struct ClientAddressResolution {
    ips: Vec<IpAddr>,
    fake: bool,
    upstream_failed: bool,
}

enum HostLookup<'a> {
    None {
        name: String,
    },
    Addresses {
        name: String,
        addresses: &'a [IpAddr],
    },
    Resolvers {
        name: String,
        resolvers: &'a [HostResolverEndpoint],
    },
    Script {
        name: String,
        script: String,
    },
    Invalid,
}

#[derive(Debug, Clone, Default)]
struct AddressAnswer {
    ips: Vec<IpAddr>,
    ttl: Option<Duration>,
}

/// Result of one upstream-ladder run, shared with concurrent same-name
/// queries through singleflight.
struct UpstreamOutcome {
    ips: Vec<IpAddr>,
    ttl: Option<Duration>,
    source: &'static str,
    failed: bool,
    steps: Vec<ControlDnsStep>,
}

type InflightSlot = tokio::sync::watch::Receiver<Option<Arc<UpstreamOutcome>>>;

/// One in-flight singleflight slot plus the id of the flight that created
/// it, so cleanups can tell a stale entry from one a newer leader replaced.
struct InflightEntry {
    slot: InflightSlot,
    id: u64,
}

/// Removes a singleflight entry on drop, covering leader cancellation: if
/// the leading future is dropped mid-chain the sender dies, waiters fall
/// back to local resolution, and this guard clears the stale entry so later
/// queries can start a fresh flight. The removal is conditional on the flight
/// id still matching: a successor leader may have already replaced the entry.
struct InflightCleanup {
    inflight: Arc<tokio::sync::Mutex<HashMap<String, InflightEntry>>>,
    host: String,
    id: u64,
}

/// Refreshes expired positive entries without making the first stale caller
/// wait. The set is bounded by the DNS cache and is cleared on completion.
struct RefreshCleanup {
    refreshing: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    host: String,
}

impl Drop for RefreshCleanup {
    fn drop(&mut self) {
        self.refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.host);
    }
}

impl Drop for InflightCleanup {
    fn drop(&mut self) {
        let inflight = Arc::clone(&self.inflight);
        let host = std::mem::take(&mut self.host);
        let id = self.id;
        // Skip silently outside a runtime: nothing can drive the resolver
        // there anyway, and spawning would panic.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        drop(handle.spawn(async move {
            let mut map = inflight.lock().await;
            if map.get(&host).is_some_and(|entry| entry.id == id) {
                map.remove(&host);
            }
        }));
    }
}

/// Shared DNS resolver.
fn choose_local_proxy_address(
    addresses: &[IpAddr],
    ipv6: bool,
    mut sample_index: impl FnMut(usize) -> usize,
) -> Option<IpAddr> {
    let usable = addresses
        .iter()
        .copied()
        .filter(|address| ipv6 || address.is_ipv4())
        .collect::<Vec<_>>();
    if usable.is_empty() {
        return None;
    }
    let index = sample_index(usable.len());
    debug_assert!(index < usable.len(), "random index must be in bounds");
    usable.get(index).copied()
}

fn usable_endpoint_addresses(
    addresses: impl IntoIterator<Item = IpAddr>,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    let addresses = ResolvedAddresses::resolved(
        addresses
            .into_iter()
            .filter(|address| ipv6_enabled || address.is_ipv4()),
    );
    addresses
        .addresses()
        .is_some_and(|addresses| !addresses.is_empty())
        .then_some(addresses)
}

async fn query_endpoint_addresses(
    server: SocketAddr,
    host: &str,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    query_udp(server, host, ipv6_enabled)
        .await
        .ok()
        .and_then(|answer| usable_endpoint_addresses(answer.ips, ipv6_enabled))
}

async fn query_endpoint_address_tier(
    servers: impl IntoIterator<Item = SocketAddr>,
    host: &str,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    use futures_util::{StreamExt, stream::FuturesUnordered};

    let mut attempts = servers
        .into_iter()
        .map(|server| query_endpoint_addresses(server, host, ipv6_enabled))
        .collect::<FuturesUnordered<_>>();
    while let Some(addresses) = attempts.next().await {
        if addresses.is_some() {
            return addresses;
        }
    }
    None
}

#[cfg(test)]
mod endpoint_bootstrap_race_tests {
    use super::query_endpoint_address_tier;
    use std::{net::IpAddr, time::Duration};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn same_tier_returns_fast_server_without_waiting_for_silent_peer() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working_address = working.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = working.recv_from(&mut query).await.unwrap();
            let mut response = query[..length].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response[8..12].fill(0);
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);
            working.send_to(&response, peer).await.unwrap();
        });

        let resolved = tokio::time::timeout(
            Duration::from_secs(1),
            query_endpoint_address_tier(
                [silent.local_addr().unwrap(), working_address],
                "race.example",
                false,
            ),
        )
        .await
        .expect("fast same-tier server must win")
        .expect("working server returns an address");
        assert_eq!(
            resolved.addresses().unwrap(),
            &["203.0.113.9".parse::<IpAddr>().unwrap()]
        );

        server.await.unwrap();
        drop(silent);
    }
}

/// Handshakes a DoH connection and returns the reusable request sender.
async fn doh_handshake_over_stream(
    stream: AnyStream,
    url: &reqwest::Url,
    skip_cert_verify: bool,
) -> Result<(DohSender, DohHttpProtocol)> {
    let host = url.host_str().context("DoH URL has no host")?;
    let (stream, protocol) = if url.scheme() == "https" {
        wrap_doh_tls(stream, host, skip_cert_verify).await?
    } else {
        (stream, DohHttpProtocol::Http1)
    };
    let sender = match protocol {
        DohHttpProtocol::Http1 => {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .context("start DoH HTTP/1.1 connection")?;
            tokio::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/1.1 connection ended with an error");
                }
            });
            DohSender::Http1(sender)
        }
        DohHttpProtocol::Http2 => {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .context("start DoH HTTP/2 connection")?;
            tokio::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/2 connection ended with an error");
                }
            });
            DohSender::Http2(sender)
        }
    };
    Ok((sender, protocol))
}

fn build_doh_request(
    url: &reqwest::Url,
    protocol: DohHttpProtocol,
    query: &[u8],
) -> Result<Request<Full<Bytes>>> {
    let host = url.host_str().context("DoH URL has no host")?;
    let port = url.port_or_known_default().context("DoH URL has no port")?;
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let host_header = format_http_host(host, port, url.scheme());
    let uri = match protocol {
        DohHttpProtocol::Http1 => path,
        DohHttpProtocol::Http2 => url.as_str().to_string(),
    };
    Request::post(uri)
        .header(hyper::header::HOST, host_header)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(query)))
        .context("build DoH request")
}

/// Sends one request and hands the (still usable) sender back to the caller
/// so pooled connections can be returned after a successful round trip.
async fn send_doh_request(
    sender: DohSender,
    request: Request<Full<Bytes>>,
) -> Result<(DohSender, hyper::Response<hyper::body::Incoming>)> {
    match sender {
        DohSender::Http1(mut sender) => {
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/1.1 request")?;
            Ok((DohSender::Http1(sender), response))
        }
        DohSender::Http2(mut sender) => {
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/2 request")?;
            Ok((DohSender::Http2(sender), response))
        }
    }
}

async fn parse_doh_body(response: hyper::Response<hyper::body::Incoming>) -> Result<Vec<u8>> {
    if !response.status().is_success() {
        bail!("DoH status {}", response.status());
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.context("read DoH response body")?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > MAX_DNS_MESSAGE_SIZE {
                bail!("DoH response exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

fn dns_http_client(skip_cert_verify: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(QUERY_TIMEOUT)
        .pool_max_idle_per_host(4);
    // Preconfigure rustls with bundled webpki roots: reqwest's default
    // rustls path loads the system CA store and fails where it does not
    // exist (slim container images).
    builder = match cached_tls_config(skip_cert_verify, true) {
        Ok(tls) => builder.use_preconfigured_tls((*tls).clone()),
        Err(_) => builder.use_rustls_tls(),
    };
    builder.build().expect("DoH HTTP client must build")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DohHttpProtocol {
    Http1,
    Http2,
}

/// Reusable DoH request sender for one pooled connection.
enum DohSender {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl DohSender {
    fn is_closed(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    /// h2 senders multiplex, so one pooled entry serves concurrent queries.
    fn protocol(&self) -> DohHttpProtocol {
        match self {
            Self::Http1(_) => DohHttpProtocol::Http1,
            Self::Http2(_) => DohHttpProtocol::Http2,
        }
    }

    fn shared_clone(&self) -> Option<Self> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(sender) => Some(Self::Http2(sender.clone())),
        }
    }
}

async fn wrap_doh_tls(
    stream: AnyStream,
    host: &str,
    skip_cert_verify: bool,
) -> Result<(AnyStream, DohHttpProtocol)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let connector = TlsConnector::from(build_doh_tls_client(skip_cert_verify)?);
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|error| anyhow::anyhow!(error))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("DoH TLS handshake to {host} over outbound policy"))?;
    let protocol = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => DohHttpProtocol::Http2,
        Some(b"http/1.1") | None => DohHttpProtocol::Http1,
        Some(protocol) => bail!(
            "DoH server negotiated unsupported ALPN `{}`",
            String::from_utf8_lossy(protocol)
        ),
    };
    Ok((AnyStream::new(tls), protocol))
}

fn format_http_host(host: &str, port: u16, scheme: &str) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if matches!((scheme, port), ("http", 80) | ("https", 443)) {
        host
    } else {
        format!("{host}:{port}")
    }
}

type DotStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type DotKey = (SocketAddr, String, bool);
type Doh3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

const DOQ_POOL_CAPACITY: usize = 128;
const DOH3_POOL_CAPACITY: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DoqSessionKey {
    host: String,
    port: u16,
    skip_cert_verify: bool,
    route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Doh3SessionKey {
    host: String,
    port: u16,
    skip_cert_verify: bool,
    route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum EncryptedQuicRouteKey {
    Direct,
    Policy { name: String, generation: u64 },
}

struct DoqSession {
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

struct Doh3Session {
    connection: quinn::Connection,
    sender: Doh3Sender,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Doh3Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct QuicClientSession {
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
}

struct PlainTcpConn {
    stream: TcpStream,
    last_used: Instant,
}

const DNS_STREAM_POOL_MAX_PER_KEY: usize = 4;
const DNS_STREAM_IDLE_MAX: Duration = Duration::from_secs(20);
const DNS_STREAM_REUSE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct PlainTcpPool {
    connections: std::sync::Mutex<HashMap<(String, u16), Vec<PlainTcpConn>>>,
}

impl PlainTcpPool {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &(String, u16)) -> Option<TcpStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(connection) = list.pop() {
            if connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(connection.stream);
            }
        }
        pool.remove(key);
        None
    }

    fn put(&self, key: (String, u16), stream: TcpStream) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|connection| connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PlainTcpConn {
                stream,
                last_used: Instant::now(),
            });
        }
    }
}

fn parse_doh3_url(raw_url: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw_url).context("parse DoH3 URL")?;
    if url.scheme() != "h3" {
        bail!("unsupported DoH3 URL scheme `{}`", url.scheme());
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("invalid DoH3 endpoint URL");
    }
    Ok(url)
}

fn doh3_https_uri(url: &reqwest::Url) -> Result<String> {
    let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
    let port = url.port().unwrap_or(443);
    let authority = format_http_host(&host, port, "https");
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    Ok(match url.query() {
        Some(query) => format!("https://{authority}{path}?{query}"),
        None => format!("https://{authority}{path}"),
    })
}

async fn connect_doh3_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
) -> Result<Arc<Doh3Session>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoH3 endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoH3 endpoint {host}:{port} resolved to no usable addresses");
    }

    let mut last_error = None;
    for address in addresses {
        let peer = SocketAddr::new(*address, port);
        match connect_doh3_session(host, peer, skip_cert_verify, None).await {
            Ok(session) => return Ok(Arc::new(session)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoH3 endpoint candidate was tried")))
        .with_context(|| format!("connect DoH3 endpoint {host}:{port}"))
}

async fn connect_doh3_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<Doh3Session> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"h3", "DoH3").await?;
    let (mut driver, sender) =
        h3::client::new(h3_quinn::Connection::new(session.connection.clone()))
            .await
            .context("initialize HTTP/3 client")?;
    let driver_task = tokio::spawn(async move {
        let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
        debug!(%error, "DoH3 connection driver stopped");
    });
    Ok(Doh3Session {
        connection: session.connection,
        sender,
        _endpoint: session.endpoint,
        driver: driver_task,
    })
}

async fn doh3_exchange(sender: &Doh3Sender, url: &reqwest::Url, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DoH3 query exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
    }
    let request = Request::post(doh3_https_uri(url)?)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(())
        .context("build DoH3 request")?;
    let mut sender = sender.clone();
    let mut stream = sender
        .send_request(request)
        .await
        .context("send DoH3 request headers")?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .context("send DoH3 request body")?;
    stream.finish().await.context("finish DoH3 request")?;

    let response = stream
        .recv_response()
        .await
        .context("receive DoH3 response headers")?;
    if !response.status().is_success() {
        bail!("DoH3 status {}", response.status());
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .context("receive DoH3 response body")?
    {
        if body.len().saturating_add(chunk.remaining()) > MAX_DNS_MESSAGE_SIZE {
            bail!("DoH3 response exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
        }
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let length = bytes.len();
            chunk.advance(length);
        }
    }
    Ok(body)
}

async fn connect_doq_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
) -> Result<Arc<DoqSession>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoQ endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoQ endpoint {host}:{port} resolved to no usable addresses");
    }

    let mut last_error = None;
    for address in addresses {
        let peer = SocketAddr::new(*address, port);
        match connect_doq_session(host, peer, skip_cert_verify, None).await {
            Ok(session) => return Ok(Arc::new(session)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoQ endpoint candidate was tried")))
        .with_context(|| format!("connect DoQ endpoint {host}:{port}"))
}

async fn connect_doq_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<DoqSession> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"doq", "DoQ").await?;
    Ok(DoqSession {
        connection: session.connection,
        _endpoint: session.endpoint,
    })
}

async fn connect_quic_client(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    alpn: &[u8],
    label: &str,
) -> Result<QuicClientSession> {
    use quinn::crypto::rustls::QuicClientConfig;

    let runtime =
        quinn::default_runtime().with_context(|| format!("no async runtime for {label}"))?;
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let bind = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = std::net::UdpSocket::bind(bind)
                .with_context(|| format!("bind UDP socket for {label}"))?;
            socket.set_nonblocking(true)?;
            runtime
                .wrap_udp_socket(socket)
                .with_context(|| format!("wrap UDP socket for {label}"))?
        }
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .with_context(|| format!("create {label} endpoint"))?;
    let tls = crate::runtime::outbound::trojan::cached_tls_config_alpn(
        skip_cert_verify,
        None,
        &[alpn.to_vec()],
        None,
        false,
    )?;
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|error| anyhow::anyhow!("{label} TLS config: {error}"))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
    let connection = endpoint
        .connect(peer, server_name)
        .with_context(|| format!("set up {label} connection to {peer}"))?
        .await
        .with_context(|| format!("{label} QUIC handshake with {server_name} at {peer}"))?;
    Ok(QuicClientSession {
        connection,
        endpoint,
    })
}

async fn doq_exchange(connection: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() < 12 {
        bail!("DoQ query is too short");
    }
    let length = u16::try_from(query.len()).context("DoQ query exceeds 65535 bytes")?;
    let mut wire_query = query.to_vec();
    wire_query[0..2].fill(0);

    let (mut send, mut receive) = connection
        .open_bi()
        .await
        .context("open DoQ query stream")?;
    send.write_all(&length.to_be_bytes())
        .await
        .context("write DoQ query length")?;
    send.write_all(&wire_query)
        .await
        .context("write DoQ query")?;
    send.finish().context("finish DoQ query stream")?;

    let response_length = receive
        .read_u16()
        .await
        .context("read DoQ response length")? as usize;
    if response_length < 12 {
        bail!("DoQ response is too short");
    }
    let mut response = vec![0; response_length];
    receive
        .read_exact(&mut response)
        .await
        .context("read DoQ response")?;
    let trailing = receive
        .read_to_end(1)
        .await
        .context("read DoQ response stream finish")?;
    if !trailing.is_empty() {
        bail!("DoQ response stream contains trailing bytes");
    }
    if response[0..2] != [0, 0] {
        bail!("DoQ response transaction ID must be zero");
    }
    // The common DNS validator compares transaction IDs. DoQ owns the zero
    // ID only on its wire, so restore the caller's ID after enforcing RFC 9250.
    response[0..2].copy_from_slice(&query[0..2]);
    Ok(response)
}

struct DotConn {
    tls: DotStream,
    last_used: Instant,
}

#[derive(Default)]
struct DotPool {
    connections: std::sync::Mutex<HashMap<DotKey, Vec<DotConn>>>,
}

impl DotPool {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &DotKey) -> Option<DotStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(conn) = list.pop() {
            if conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(conn.tls);
            }
        }
        pool.remove(key);
        None
    }

    fn put(&self, key: DotKey, tls: DotStream) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|conn| conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(DotConn {
                tls,
                last_used: Instant::now(),
            });
        }
    }
}

/// Pooled encrypted-DNS connections dialed through the outbound policy.
/// Without this every cache miss would pay proxy dial + TLS + HTTP
/// handshake costs again.
enum OutboundDnsConn {
    Tcp(AnyStream),
    Dot(AnyStream),
    Doh(DohSender),
}

struct PooledOutboundDnsConn {
    conn: OutboundDnsConn,
    last_used: Instant,
    /// Outbound policy the connection was dialed through, plus that
    /// policy's generation at dial time. Entries whose policy or group
    /// state has since changed are discarded on take.
    policy: String,
    generation: u64,
}

#[derive(Default)]
struct OutboundDnsConnPool {
    connections: std::sync::Mutex<HashMap<String, Vec<PooledOutboundDnsConn>>>,
    doh_dial_locks: std::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
}

impl OutboundDnsConnPool {
    fn doh_dial_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .doh_dial_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &str, policy: &str, generation: u64) -> Option<OutboundDnsConn> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(entry) = list.pop() {
            let current = entry.policy == policy && entry.generation == generation;
            if entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX && current {
                return Some(entry.conn);
            }
            // Idle-expired, or dialed before a routing/group change.
        }
        pool.remove(key);
        None
    }

    fn share_doh(&self, key: &str, policy: &str, generation: u64) -> Option<DohSender> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (shared, empty) = {
            let list = pool.get_mut(key)?;
            list.retain(|entry| {
                entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX
                    && entry.policy == policy
                    && entry.generation == generation
            });
            let shared = list.iter_mut().rev().find_map(|entry| match &entry.conn {
                OutboundDnsConn::Doh(sender) if !sender.is_closed() => {
                    let shared = sender.shared_clone()?;
                    entry.last_used = Instant::now();
                    Some(shared)
                }
                _ => None,
            });
            (shared, list.is_empty())
        };
        if empty {
            pool.remove(key);
        }
        shared
    }

    fn discard_doh(&self, key: &str, policy: &str, generation: u64) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let empty = if let Some(list) = pool.get_mut(key) {
            list.retain(|entry| {
                !matches!(entry.conn, OutboundDnsConn::Doh(_))
                    || entry.policy != policy
                    || entry.generation != generation
            });
            list.is_empty()
        } else {
            false
        };
        if empty {
            pool.remove(key);
        }
    }

    fn put(&self, key: String, conn: OutboundDnsConn, policy: String, generation: u64) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|entry| entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PooledOutboundDnsConn {
                conn,
                last_used: Instant::now(),
                policy,
                generation,
            });
        }
    }
}

#[cfg(test)]
mod outbound_doh_pool_tests {
    use super::{DohSender, OutboundDnsConn, OutboundDnsConnPool};
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::convert::Infallible;

    #[tokio::test]
    async fn h2_sender_stays_in_pool_while_queries_share_clones() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service = service_fn(|_| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .expect("HTTP/2 handshake succeeds");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let pool = OutboundDnsConnPool::default();
        pool.put(
            "doh:test".to_string(),
            OutboundDnsConn::Doh(DohSender::Http2(sender)),
            "Proxy".to_string(),
            7,
        );

        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert_eq!(
            pool.connections
                .lock()
                .expect("pool lock")
                .get("doh:test")
                .map(Vec::len),
            Some(1)
        );

        drop(pool);
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn same_endpoint_connection_setup_is_single_flight() {
        let pool = OutboundDnsConnPool::default();
        let first = pool.doh_dial_lock("doh:test");
        let second = pool.doh_dial_lock("doh:test");
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let guard = first.lock().await;
        let waiter = tokio::spawn(second.lock_owned());

        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("setup waiter must be released")
            .expect("setup waiter task succeeds");
    }
}

async fn dot_connect(
    host: &str,
    port: u16,
    sni: &str,
    skip_cert: bool,
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<(SocketAddr, DotStream)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let tcp = tcp_connect_with_addresses(host, port, options, resolved_addresses)
        .await
        .with_context(|| format!("DoT connect {host}:{port}"))?;
    let peer = tcp.peer_addr().context("read DoT peer address")?;
    let config = build_tls_client(skip_cert)?;
    let connector = TlsConnector::from(config);
    let name =
        ServerName::try_from(sni.to_string()).map_err(|e| anyhow::anyhow!("DoT SNI: {e}"))?;
    let tls = connector
        .connect(name, tcp)
        .await
        .context("DoT handshake")?;
    Ok((peer, tls))
}

async fn dns_tcp_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).context("DNS TCP query exceeds 65535 bytes")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

#[cfg(test)]
async fn query_dot(
    pool: &DotPool,
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    skip_cert: bool,
) -> Result<Vec<u8>> {
    query_dot_endpoint(
        pool,
        &addr.ip().to_string(),
        addr.port(),
        sni,
        query,
        skip_cert,
        DialOptions {
            ipv6: addr.is_ipv6(),
            timeout: QUERY_TIMEOUT,
            ..DialOptions::default()
        },
        ResolvedAddresses::resolved([addr.ip()]),
    )
    .await
}

#[allow(clippy::too_many_arguments)] // endpoint identity, DNS wire request, and dial policy
async fn query_dot_endpoint(
    pool: &DotPool,
    host: &str,
    port: u16,
    sni: &str,
    query: &[u8],
    skip_cert: bool,
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<Vec<u8>> {
    let result = tokio::time::timeout(QUERY_TIMEOUT, async {
        if let Some(addresses) = resolved_addresses.addresses() {
            for address in addresses {
                let key = (SocketAddr::new(*address, port), sni.to_string(), skip_cert);
                if let Some(mut tls) = pool.take(&key) {
                    match tokio::time::timeout(
                        DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                        dns_tcp_exchange(&mut tls, query),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => {
                            pool.put(key, tls);
                            return Ok(resp);
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(address = %key.0, %error, "pooled DoT connection failed; reconnecting")
                        }
                        Err(_) => tracing::debug!(address = %key.0, "pooled DoT connection stalled; reconnecting"),
                    }
                }
            }
        }
        let (peer, mut tls) =
            dot_connect(host, port, sni, skip_cert, options, resolved_addresses).await?;
        let resp = dns_tcp_exchange(&mut tls, query).await?;
        let key = (peer, sni.to_string(), skip_cert);
        pool.put(key, tls);
        Ok(resp)
    })
    .await;
    match result {
        Ok(inner) => inner,
        Err(_) => bail!("DoT query to {host}:{port} timed out"),
    }
}

fn build_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, false)
}

/// DoH variant advertising h2/http1.1 over ALPN.
fn build_doh_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, true)
}

/// TLS client configs are expensive to build (root-store copy + provider
/// setup) and their inputs never change at runtime, so cache every variant.
pub(crate) fn cached_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    static PLAIN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    static PLAIN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    let slot = match (skip_cert, alpn) {
        (false, false) => &PLAIN_VERIFY,
        (true, false) => &PLAIN_SKIP,
        (false, true) => &ALPN_VERIFY,
        (true, true) => &ALPN_SKIP,
    };
    if let Some(config) = slot.get() {
        return Ok(Arc::clone(config));
    }
    let config = build_tls_config(skip_cert, alpn)?;
    Ok(Arc::clone(slot.get_or_init(|| config)))
}

fn build_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if skip_cert {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if alpn {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls_pki_types::CertificateDer<'_>,
        _i: &[rustls_pki_types::CertificateDer<'_>],
        _s: &rustls_pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// --- hijack DNS server ---

/// Owns hijack UDP/TCP abort handles; `abort()` frees binds for reload.
pub struct HijackServers {
    aborts: Vec<tokio::task::AbortHandle>,
}

impl HijackServers {
    pub(crate) fn empty() -> Self {
        Self { aborts: Vec::new() }
    }

    /// Abort all hijack listeners (safe under Arc — uses AbortHandle).
    pub fn abort(&self) {
        for a in &self.aborts {
            a.abort();
        }
    }
}

impl Drop for HijackServers {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Spawn paired UDP/TCP DNS listeners for `hijack-dns`.
pub fn spawn_hijack_servers(
    resolver: Arc<DnsResolver>,
    transparent_port: Option<u16>,
) -> HijackServers {
    let mut aborts = Vec::new();
    for bind in &resolver.cfg.hijack_binds {
        let bind = *bind;
        let transparent = transparent_port == Some(bind.port());
        let (udp, tcp, local) = match bind_hijack_pair(bind, transparent) {
            Ok(sockets) => sockets,
            Err(error) => {
                warn!(%bind, %error, "dns hijack listener exited");
                continue;
            }
        };
        info!(configured = %bind, %local, transparent, "dns hijack listening (UDP/TCP)");
        let resolver = Arc::clone(&resolver);
        let handle = tokio::spawn(async move {
            if let Err(error) = run_hijack_pair(udp, tcp, resolver, transparent).await {
                warn!(%bind, %error, "dns hijack listener exited");
            }
        });
        aborts.push(handle.abort_handle());
        // Detach join handle: lifetime owned by AbortHandle + runtime
        drop(handle);
    }
    HijackServers { aborts }
}

/// Exact host, then parent suffixes (`a.b.corp` → `b.corp` → `corp`).
fn domain_servers_for<'a>(
    map: &'a HashMap<String, Vec<SocketAddr>>,
    host: &str,
) -> Option<&'a Vec<SocketAddr>> {
    if let Some(s) = map.get(host) {
        return Some(s);
    }
    let mut rest = host;
    while let Some((_, suffix)) = rest.split_once('.') {
        if let Some(s) = map.get(suffix) {
            return Some(s);
        }
        rest = suffix;
    }
    None
}

fn bind_hijack_pair(
    bind: SocketAddr,
    transparent: bool,
) -> Result<(UdpSocket, TcpListener, SocketAddr)> {
    let udp = bind_hijack_udp(bind, transparent)?;
    let local = udp.local_addr()?;
    let tcp = bind_hijack_tcp(local, transparent)?;
    Ok((udp, tcp, local))
}

fn configure_hijack_transparency(
    socket: &Socket,
    bind: SocketAddr,
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if transparent {
        if bind.is_ipv4() {
            socket.set_ip_transparent_v4(true).with_context(|| {
                format!("set IP_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        } else {
            socket.set_ip_transparent_v6(true).with_context(|| {
                format!("set IPV6_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, bind, transparent);
    Ok(())
}

async fn run_hijack_pair(
    udp: UdpSocket,
    tcp: TcpListener,
    resolver: Arc<DnsResolver>,
    transparent: bool,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_HIJACK_INFLIGHT));
    tokio::try_join!(
        run_hijack_udp(
            udp,
            Arc::clone(&resolver),
            Arc::clone(&permits),
            transparent,
        ),
        run_hijack_tcp(tcp, resolver, permits),
    )?;
    Ok(())
}

fn bind_hijack_udp(bind: SocketAddr, transparent: bool) -> Result<UdpSocket> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .with_context(|| format!("create reusable UDP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on UDP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on UDP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on UDP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    #[cfg(target_os = "linux")]
    {
        let (level, original_destination, packet_info, family) = if bind.is_ipv4() {
            (
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                libc::IP_PKTINFO,
                "IPv4",
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVORIGDSTADDR,
                libc::IPV6_RECVPKTINFO,
                "IPv6",
            )
        };
        set_bool_socket_option(socket.as_raw_fd(), level, original_destination, true)
            .with_context(|| format!("enable original destination on {family} hijack-dns"))?;
        set_bool_socket_option(socket.as_raw_fd(), level, packet_info, true)
            .with_context(|| format!("enable packet info on {family} hijack-dns"))?;
    }
    socket
        .set_nonblocking(true)
        .context("set hijack-dns UDP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable UDP hijack-dns {bind}"))?;
    let socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(socket).context("register reusable hijack-dns UDP socket with Tokio")
}

fn bind_hijack_tcp(bind: SocketAddr, transparent: bool) -> Result<TcpListener> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("create reusable TCP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on TCP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on TCP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on TCP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    socket
        .set_nonblocking(true)
        .context("set hijack-dns TCP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable TCP hijack-dns {bind}"))?;
    socket
        .listen(1024)
        .context("listen on reusable TCP hijack-dns socket")?;
    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener).context("register reusable hijack-dns TCP socket with Tokio")
}

async fn run_hijack_udp(
    sock: UdpSocket,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
    transparent: bool,
) -> Result<()> {
    let listener_port = sock
        .local_addr()
        .context("read hijack-dns UDP listener address")?
        .port();
    let transparent_reply_pool = Arc::new(TproxyUdpReplyPool::default());
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; MAX_DNS_MESSAGE_SIZE];
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            received = recv_hijack_udp(&sock, &mut buf, listener_port) => {
                let (req, peer, local_destination) = received?;
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS query at concurrency limit"));
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                let sock = Arc::clone(&sock);
                let transparent_reply_pool = Arc::clone(&transparent_reply_pool);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        match answer_udp_query_for_client(
                            &resolver,
                            &req,
                            MAX_UDP_DNS_PAYLOAD,
                            peer,
                        )
                            .await
                        {
                            Ok(Some(resp)) => {
                                if let Err(error) = send_hijack_udp_response(
                                    &sock,
                                    listener_port,
                                    &transparent_reply_pool,
                                    local_destination,
                                    peer,
                                    &resp,
                                    transparent,
                                )
                                .await
                                {
                                    debug!(%error, "send hijack DNS UDP response failed");
                                }
                            }
                            Ok(None) => {}
                            Err(e) => debug!(error = %e, "hijack dns answer failed"),
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS UDP task failed");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct HijackUdpDestination {
    original: SocketAddr,
    local: SocketAddr,
}

#[cfg(not(target_os = "linux"))]
type HijackUdpDestination = ();

async fn recv_hijack_udp(
    socket: &UdpSocket,
    scratch: &mut [u8],
    listener_port: u16,
) -> Result<(Vec<u8>, SocketAddr, Option<HijackUdpDestination>)> {
    #[cfg(target_os = "linux")]
    {
        let datagram = recv_tproxy_udp(socket, scratch, listener_port).await?;
        Ok((
            datagram.payload,
            datagram.source,
            Some(HijackUdpDestination {
                original: datagram.destination,
                local: datagram
                    .local_destination
                    .context("hijack DNS UDP datagram omitted local-destination metadata")?,
            }),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = listener_port;
        let (length, peer) = socket.recv_from(scratch).await?;
        Ok((scratch[..length].to_vec(), peer, None))
    }
}

async fn send_hijack_udp_response(
    socket: &UdpSocket,
    listener_port: u16,
    transparent_reply_pool: &TproxyUdpReplyPool,
    destination: Option<HijackUdpDestination>,
    peer: SocketAddr,
    response: &[u8],
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let destination = destination.context("hijack DNS UDP response omitted its destination")?;
        if transparent {
            if destination.original.port() == listener_port {
                return send_udp_reply_from(
                    socket,
                    listener_port,
                    destination.original,
                    peer,
                    response,
                )
                .await;
            }
            return transparent_reply_pool
                .send(destination.original, peer, response)
                .await;
        }
        return send_udp_reply_from(socket, listener_port, destination.local, peer, response).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            listener_port,
            transparent_reply_pool,
            destination,
            transparent,
        );
        socket.send_to(response, peer).await?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod hijack_udp_reply_tests {
    use super::*;

    #[tokio::test]
    async fn transparent_redirect_reply_reuses_listener_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener_port = socket.local_addr().unwrap().port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let destination = HijackUdpDestination {
            original: SocketAddr::from(([127, 0, 0, 1], listener_port)),
            local: SocketAddr::from(([127, 0, 0, 1], listener_port)),
        };

        send_hijack_udp_response(
            &socket,
            listener_port,
            &TproxyUdpReplyPool::default(),
            Some(destination),
            peer_addr,
            b"reply",
            true,
        )
        .await
        .unwrap();

        let mut response = [0u8; 16];
        let (length, source) = peer.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..length], b"reply");
        assert_eq!(source.port(), listener_port);
    }
}

async fn run_hijack_tcp(
    listener: TcpListener,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS TCP connection at concurrency limit"));
                    drop(stream);
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        if let Err(error) =
                            serve_hijack_tcp_stream_for_client(stream, &resolver, peer).await
                        {
                            debug!(%error, "hijack DNS TCP connection failed");
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS TCP task failed");
                }
            }
        }
    }
}

fn try_hijack_permit(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(permits).try_acquire_owned().ok()
}

#[cfg(test)]
pub(crate) async fn serve_hijack_tcp_stream<S>(mut stream: S, resolver: &DnsResolver) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_hijack_tcp_stream_inner(&mut stream, resolver, None).await
}

pub(crate) async fn serve_hijack_tcp_stream_for_client<S>(
    mut stream: S,
    resolver: &DnsResolver,
    client: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    serve_hijack_tcp_stream_inner(&mut stream, resolver, Some((family, client))).await
}

async fn serve_hijack_tcp_stream_inner<S>(
    stream: &mut S,
    resolver: &DnsResolver,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(request) = read_dns_tcp_frame(stream).await? else {
            stream.shutdown().await?;
            return Ok(());
        };
        let Some(response) = answer_query_for_client(
            resolver,
            &request,
            client.map(|(family, _)| family),
            client.map(|(_, address)| address),
        )
        .await?
        else {
            continue;
        };
        let length =
            u16::try_from(response.len()).context("DNS TCP response exceeds 65535 bytes")?;
        tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await
        .context("DNS TCP response write timed out")??;
    }
}

async fn read_dns_tcp_frame<S>(stream: &mut S) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    let first = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read(&mut length[..1]))
        .await
        .context("DNS TCP connection idle timeout")??;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut length[1..]))
        .await
        .context("DNS TCP length prefix timed out")??;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        bail!("DNS TCP query has an empty frame");
    }
    let mut request = vec![0u8; length];
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut request))
        .await
        .context("DNS TCP query body timed out")??;
    Ok(Some(request))
}

#[cfg(test)]
pub(crate) async fn answer_udp_query(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
) -> Result<Option<Vec<u8>>> {
    answer_udp_query_inner(resolver, request, transport_limit, None).await
}

pub(crate) async fn answer_udp_query_for_client(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: SocketAddr,
) -> Result<Option<Vec<u8>>> {
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    answer_udp_query_inner(resolver, request, transport_limit, Some((family, client))).await
}

async fn answer_udp_query_inner(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<Option<Vec<u8>>> {
    let Some(response) = answer_query_for_client(
        resolver,
        request,
        client.map(|(family, _)| family),
        client.map(|(_, address)| address),
    )
    .await?
    else {
        return Ok(None);
    };
    let limit = dns_udp_payload_limit(request)?.min(transport_limit);
    if response.len() <= limit {
        return Ok(Some(response));
    }
    truncate_dns_response(&response).map(Some)
}

#[cfg(test)]
async fn answer_query(resolver: &DnsResolver, req: &[u8]) -> Result<Option<Vec<u8>>> {
    answer_query_for_family(resolver, req, None).await
}

#[cfg(test)]
async fn answer_query_for_family(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
) -> Result<Option<Vec<u8>>> {
    answer_query_for_client(resolver, req, client_family, None).await
}

async fn answer_query_for_client(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
    client: Option<SocketAddr>,
) -> Result<Option<Vec<u8>>> {
    if req.len() < 12 {
        bail!("short query");
    }
    let flags = u16::from_be_bytes([req[2], req[3]]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        bail!("unsupported DNS query flags");
    }
    if u16::from_be_bytes([req[4], req[5]]) != 1 {
        bail!("DNS query must contain exactly one question");
    }
    let id = &req[0..2];
    // parse qname + qtype from question
    let question = parse_dns_question(req)?;
    if question.qclass != 1 {
        bail!("unsupported DNS question class {}", question.qclass);
    }
    if let Some(policy_name) = resolver.pre_matching_policy(&question.name, client) {
        let policy = crate::runtime::reject::RejectPolicy::from_name(&policy_name)
            .expect("validated pre-matching policy must belong to the REJECT family");
        match resolver.cfg.reject_tracker.decide(policy, &question.name) {
            crate::runtime::reject::RejectDecision::Drop => return Ok(None),
            crate::runtime::reject::RejectDecision::Respond(
                crate::runtime::reject::RejectPolicy::NoDrop,
            ) if question.qtype == 1 => {
                return Ok(Some(address_response(req, &question, [198, 18, 0, 244])?));
            }
            crate::runtime::reject::RejectDecision::Respond(_) => {
                return Ok(Some(dns_error_response(req, &question, 0)?));
            }
        }
    }
    if normalize_name(&question.name) == "use-application-dns.net" {
        return Ok(Some(dns_error_response(req, &question, 3)?));
    }
    if question.qtype == 65 && !resolver.cfg.allow_svcb {
        return Ok(Some(dns_error_response(req, &question, 4)?));
    }
    if !matches!(question.qtype, 1 | 28) {
        return match resolver.relay_message(req, &question.name).await {
            Ok(response) => Ok(Some(response)),
            Err(error) => {
                debug!(
                    host = %question.name,
                    qtype = question.qtype,
                    %error,
                    "non-address DNS relay failed; returning SERVFAIL"
                );
                Ok(Some(dns_error_response(req, &question, 2)?))
            }
        };
    }
    let resolution = resolver
        .resolve_for_client_family(&question.name, question.qtype, client_family)
        .await;
    if resolution.upstream_failed && resolution.ips.is_empty() {
        return Ok(Some(dns_error_response(req, &question, 2)?));
    }
    if !resolution.fake
        && let Some(client) = client
    {
        resolver
            .remember_real_answers(client.ip(), &question.name, &resolution.ips)
            .await;
    }

    // Build response: copy question, add answers
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(id);
    // flags: response, recursion available
    let response_flags = 0x8000u16 | (flags & 0x0100) | 0x0080; // QR + client RD + RA
    out.extend_from_slice(&response_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    let answer_count = u16::try_from(resolution.ips.len()).context("too many DNS answers")?;
    out.extend_from_slice(&answer_count.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // question
    out.extend_from_slice(&req[12..question.end]);
    // answers
    let answer_ttl = if resolution.fake { 30_u32 } else { 60_u32 };
    for ip in resolution.ips {
        // name pointer to offset 12
        out.extend_from_slice(&[0xc0, 0x0c]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes()); // A
                out.extend_from_slice(&1u16.to_be_bytes()); // IN
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    if out.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS response exceeds 65535 bytes");
    }
    Ok(Some(out))
}

fn address_response(request: &[u8], question: &DnsQuestion, address: [u8; 4]) -> Result<Vec<u8>> {
    let mut response = dns_error_response(request, question, 0)?;
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x01, // A
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // 60s TTL
        0x00, 0x04,
    ]);
    response.extend_from_slice(&address);
    Ok(response)
}

fn dns_error_response(req: &[u8], question: &DnsQuestion, rcode: u16) -> Result<Vec<u8>> {
    if rcode > 0x0f {
        bail!("DNS response rcode is out of range");
    }
    let query_flags = u16::from_be_bytes([req[2], req[3]]);
    let response_flags = 0x8000u16 | (query_flags & 0x7900) | 0x0080 | rcode;
    let mut response = Vec::with_capacity(question.end);
    response.extend_from_slice(&req[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0; 6]);
    response.extend_from_slice(&req[12..question.end]);
    Ok(response)
}

fn dns_udp_payload_limit(message: &[u8]) -> Result<usize> {
    if message.len() < 12 {
        bail!("short query");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    for _ in 0..answer_count.saturating_add(authority_count) {
        offset = skip_dns_record(message, offset)?.0;
    }

    let mut limit = 512usize;
    for _ in 0..additional_count {
        let (next, record_type, class) = skip_dns_record(message, offset)?;
        if record_type == 41 {
            limit = usize::from(class).clamp(512, MAX_UDP_DNS_PAYLOAD);
        }
        offset = next;
    }
    Ok(limit)
}

fn skip_dns_record(message: &[u8], offset: usize) -> Result<(usize, u16, u16)> {
    let header = skip_name(message, offset)?;
    if header + 10 > message.len() {
        bail!("truncated DNS resource record");
    }
    let record_type = u16::from_be_bytes([message[header], message[header + 1]]);
    let class = u16::from_be_bytes([message[header + 2], message[header + 3]]);
    let data_length = usize::from(u16::from_be_bytes([
        message[header + 8],
        message[header + 9],
    ]));
    let next = header
        .checked_add(10)
        .and_then(|offset| offset.checked_add(data_length))
        .context("DNS resource record length overflow")?;
    if next > message.len() {
        bail!("truncated DNS resource record data");
    }
    Ok((next, record_type, class))
}

fn truncate_dns_response(response: &[u8]) -> Result<Vec<u8>> {
    let question = parse_dns_question(response)?;
    let mut truncated = response[..question.end].to_vec();
    let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
    truncated[2..4].copy_from_slice(&flags.to_be_bytes());
    truncated[6..12].fill(0);
    Ok(truncated)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
    end: usize,
}

fn parse_dns_question(msg: &[u8]) -> Result<DnsQuestion> {
    if msg.len() < 12 {
        bail!("DNS message is too short");
    }
    let (name, end_of_name) = parse_dns_name(msg, 12)?;
    if end_of_name + 4 > msg.len() {
        bail!("DNS question is truncated");
    }
    Ok(DnsQuestion {
        name,
        qtype: u16::from_be_bytes([msg[end_of_name], msg[end_of_name + 1]]),
        qclass: u16::from_be_bytes([msg[end_of_name + 2], msg[end_of_name + 3]]),
        end: end_of_name + 4,
    })
}

fn parse_dns_name(msg: &[u8], start: usize) -> Result<(String, usize)> {
    let mut offset = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut expanded_len = 0usize;
    let mut visited = std::collections::HashSet::new();

    loop {
        if offset >= msg.len() {
            bail!("DNS name exceeds message");
        }
        let length = msg[offset];
        if length == 0 {
            let end = next.unwrap_or(offset + 1);
            return Ok((labels.join(".").to_ascii_lowercase(), end));
        }
        if length & 0xc0 == 0xc0 {
            if offset + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((length & 0x3f) as usize) << 8) | msg[offset + 1] as usize;
            if !visited.insert(pointer) {
                bail!("cyclic DNS name pointer");
            }
            next.get_or_insert(offset + 2);
            offset = pointer;
            jumps += 1;
            if jumps > 64 {
                bail!("too many DNS name pointers");
            }
            continue;
        }
        if length & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let length = length as usize;
        offset += 1;
        if offset + length > msg.len() {
            bail!("DNS label exceeds message");
        }
        expanded_len = expanded_len.saturating_add(length + 1);
        if expanded_len > 255 {
            bail!("DNS name is too long");
        }
        let label =
            std::str::from_utf8(&msg[offset..offset + length]).context("DNS label is not UTF-8")?;
        labels.push(label.to_string());
        offset += length;
    }
}

// --- shared wire helpers ---

fn normalize_name(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_absolute_simple_name(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_name(trimmed);
    trimmed.ends_with('.')
        && !normalized.is_empty()
        && !normalized.contains('.')
        && normalized.parse::<IpAddr>().is_err()
}

fn uses_system_hostname_resolver(host: &str) -> bool {
    let normalized = normalize_name(host);
    if normalized.is_empty() || normalized.parse::<IpAddr>().is_ok() {
        return false;
    }
    normalized.ends_with(".local") || (!normalized.contains('.') && !is_absolute_simple_name(host))
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn validate_query_name(name: &str) -> Result<String> {
    let name = normalize_name(name);
    if name.is_empty() {
        bail!("DNS query name must not be empty");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(name);
    }
    if name.len() > 253 {
        bail!("DNS query name is too long");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS query name contains an invalid label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("DNS query name contains an invalid label");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("DNS query name contains unsupported characters");
        }
    }
    Ok(name)
}

fn record_dns_step(
    steps: &mut Vec<ControlDnsStep>,
    enabled: bool,
    stage: &str,
    status: &str,
    started: Instant,
) {
    if !enabled {
        return;
    }
    steps.push(ControlDnsStep {
        stage: stage.into(),
        status: status.into(),
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
}

async fn lookup_etc_hosts(host: &str) -> Vec<IpAddr> {
    crate::runtime::etc_hosts::lookup(host).await
}

async fn query_udp(server: SocketAddr, name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let q = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange(server, &q, 1).await;
    }
    let q6 = build_query(name, 28)?;
    // Two serial RTTs per lookup add up; query both families concurrently.
    query_address_families(udp_exchange(server, &q, 1), udp_exchange(server, &q6, 28)).await
}

/// Resolve one policy endpoint using the configured system DNS servers while
/// binding every query socket to the policy's selected interface.
///
/// This intentionally bypasses the shared resolver cache: answers obtained on
/// one interface must not be reused by a policy bound to another interface.
pub(crate) async fn resolve_system_on_interface(
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<Vec<IpAddr>> {
    let servers = system_dns_servers()?;
    let (answer, _) = race_first_nonempty(
        servers
            .into_iter()
            .map(|server| query_udp_on_interface(server, name, want_v6, binding)),
    )
    .await;
    answer.map(|answer| answer.ips).with_context(|| {
        format!(
            "DNS lookup for {name} on interface `{}` failed",
            binding.name()
        )
    })
}

async fn query_udp_on_interface(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<AddressAnswer> {
    let query_v4 = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange_on_interface(server, &query_v4, 1, binding).await;
    }
    let query_v6 = build_query(name, 28)?;
    query_address_families(
        udp_exchange_on_interface(server, &query_v4, 1, binding),
        udp_exchange_on_interface(server, &query_v6, 28, binding),
    )
    .await
}

async fn udp_exchange_on_interface(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let options = DialOptions::default().with_interface(Some(binding));
        let socket = crate::runtime::outbound::bind_udp_socket(server.is_ipv6(), options)?;
        socket.connect(server).await?;
        socket.send(query).await?;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = socket.recv(&mut response).await?;
        response.truncate(length);
        if validate_dns_response_message(query, &response, true)? {
            let mut stream = tcp_connect_with_addresses(
                &server.ip().to_string(),
                server.port(),
                options,
                ResolvedAddresses::resolved([server.ip()]),
            )
            .await?;
            stream.write_u16(query.len() as u16).await?;
            stream.write_all(query).await?;
            stream.flush().await?;
            let length = stream.read_u16().await? as usize;
            let mut response = vec![0_u8; length];
            stream.read_exact(&mut response).await?;
            validate_dns_response(query, &response)?;
            return parse_answers(&response, qtype);
        }
        parse_answers(&response, qtype)
    })
    .await
    .with_context(|| {
        format!(
            "DNS query to {server} on interface `{}` timed out",
            binding.name()
        )
    })?
}

async fn query_system_addresses(name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let addresses = tokio::time::timeout(QUERY_TIMEOUT, tokio::net::lookup_host((name, 0)))
        .await
        .with_context(|| format!("system DNS lookup for {name} timed out"))?
        .with_context(|| format!("system DNS lookup for {name}"))?;
    let mut ips = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if (want_v6 || ip.is_ipv4()) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(AddressAnswer { ips, ttl: None })
}

async fn system_resolver_message(query: &[u8]) -> Result<Vec<u8>> {
    let query = query.to_vec();
    tokio::time::timeout(
        QUERY_TIMEOUT,
        tokio::task::spawn_blocking(move || system_resolver_message_blocking(&query)),
    )
    .await
    .context("system resolver query timed out")?
    .context("system resolver task failed")?
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    use std::ffi::{CString, c_int};

    let question = parse_dns_question(query)?;
    let name = CString::new(question.name).context("DNS name contains a NUL byte")?;
    let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
    // SAFETY: pointers remain valid for the duration of the synchronous call,
    // and the output buffer length is passed exactly as allocated.
    let length = unsafe {
        platform_res_query(
            name.as_ptr(),
            i32::from(question.qclass),
            i32::from(question.qtype),
            response.as_mut_ptr(),
            c_int::try_from(response.len()).expect("DNS message limit fits c_int"),
        )
    };
    if length < 0 {
        bail!("system resolver query failed");
    }
    response.truncate(usize::try_from(length).context("invalid system DNS response length")?);
    if response.len() < 2 {
        bail!("system DNS response is too short");
    }
    response[0..2].copy_from_slice(&query[0..2]);
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_9_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_resolver_message_blocking(_query: &[u8]) -> Result<Vec<u8>> {
    bail!("system resolver wire queries are unsupported on this platform")
}

fn udp_bind_address(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[cfg(test)]
mod udp_bind_address_tests {
    use super::udp_bind_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn selects_unspecified_address_for_server_family() {
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }
}

async fn udp_exchange(server: SocketAddr, query: &[u8], qtype: u16) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let sock = UdpSocket::bind(udp_bind_address(server)).await?;
        sock.connect(server).await?;
        sock.send(query).await?;
        let mut buf = [0_u8; 1500];
        let length = sock.recv(&mut buf).await?;
        let response = &buf[..length];
        if validate_dns_response_message(query, response, true)? {
            return tcp_exchange(server, query, qtype).await;
        }
        parse_answers(response, qtype)
    })
    .await
    .context("dns query timeout")?
}

async fn udp_exchange_message(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let socket = UdpSocket::bind(udp_bind_address(server)).await?;
        socket.connect(server).await?;
        socket.send(query).await?;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = socket.recv(&mut response).await?;
        response.truncate(length);
        if validate_dns_response_for_relay(query, &response, true)? {
            return tcp_exchange_message(server, query).await;
        }
        Ok(response)
    })
    .await
    .with_context(|| format!("DNS query to {server} timed out"))?
}

fn append_dns_response_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let next_len = body
        .len()
        .checked_add(chunk.len())
        .context("dns-over-https response length overflow")?;
    if next_len > MAX_DNS_MESSAGE_SIZE {
        bail!("dns-over-https response exceeds wire message limit");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod doh_body_limit_tests {
    use super::{MAX_DNS_MESSAGE_SIZE, append_dns_response_chunk};

    #[test]
    fn accepts_wire_limit_and_rejects_oversized_chunked_body() {
        let mut body = vec![0_u8; MAX_DNS_MESSAGE_SIZE - 1];
        append_dns_response_chunk(&mut body, &[1]).expect("wire-size response must be accepted");
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);

        let error = append_dns_response_chunk(&mut body, &[2])
            .expect_err("oversized response must be rejected");
        assert!(error.to_string().contains("exceeds wire message limit"));
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);
    }
}

async fn tcp_exchange(server: SocketAddr, query: &[u8], qtype: u16) -> Result<AddressAnswer> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS query exceeds the TCP framing limit");
    }
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    stream.write_u16(query.len() as u16).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let length = stream.read_u16().await? as usize;
    if length < 12 {
        bail!("DNS TCP response is too short");
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    validate_dns_response(query, &response)?;
    parse_answers(&response, qtype)
}

async fn tcp_exchange_message(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    let response = dns_tcp_exchange(&mut stream, query).await?;
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

/// Races futures and returns the first non-empty success, dropping the rest.
/// The second value reports whether every candidate failed.
async fn race_first_nonempty<F>(
    futures: impl IntoIterator<Item = F>,
) -> (Option<AddressAnswer>, bool)
where
    F: std::future::Future<Output = Result<AddressAnswer>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut failed = false;
    let mut responded = false;
    while let Some(result) = running.next().await {
        match result {
            Ok(found) if !found.ips.is_empty() => return (Some(found), failed),
            Ok(_) => responded = true,
            Err(_) => failed = true,
        }
    }
    (None, failed && !responded)
}

/// Returns the first structurally valid wire response. An upstream rcode is a
/// result, not a transport failure, so NXDOMAIN/SERVFAIL stop the race just as
/// NOERROR does.
async fn race_first_response<F>(futures: impl IntoIterator<Item = F>) -> Result<Vec<u8>>
where
    F: std::future::Future<Output = Result<Vec<u8>>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut last_error = None;
    while let Some(result) = running.next().await {
        match result {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS upstream list is empty")))
}

fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for raw DNS relay")?;
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if !fields
            .next()
            .is_some_and(|field| field.eq_ignore_ascii_case("nameserver"))
        {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let address = raw_address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split('%')
            .next()
            .unwrap_or(raw_address);
        let Ok(address) = address.parse::<IpAddr>() else {
            continue;
        };
        let server = SocketAddr::new(address, 53);
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver");
    }
    Ok(servers)
}

pub(crate) fn build_probe_query(name: &str) -> Result<Vec<u8>> {
    build_query(name, 1)
}

pub(crate) fn validate_probe_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response(query, response)
}

fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>> {
    let id = rand::random::<u16>();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            bail!("dns label too long");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn validate_dns_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response_message(query, response, false).map(|_| ())
}

fn validate_dns_response_for_relay(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

/// Validates the response identity and returns whether the TC bit is set.
/// Callers may allow TC only when they immediately retry the same query over
/// a reliable transport.
fn validate_dns_response_message(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    let rcode = response_flags & 0x000f;
    if rcode != 0 {
        bail!("DNS response error code {rcode}");
    }
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

fn validate_dns_response_envelope(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    if query.len() < 12 || response.len() < 12 {
        bail!("DNS query or response is too short");
    }
    if query[0..2] != response[0..2] {
        bail!("DNS response transaction ID mismatch");
    }

    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if query_flags & 0x8000 != 0 {
        bail!("DNS query has the response bit set");
    }
    if response_flags & 0x8000 == 0 {
        bail!("DNS response is missing the response bit");
    }
    if query_flags & 0x7800 != response_flags & 0x7800 {
        bail!("DNS response opcode mismatch");
    }
    let truncated = response_flags & 0x0200 != 0;
    if truncated && !allow_truncated {
        bail!("truncated DNS response is not supported");
    }

    let query_questions = u16::from_be_bytes([query[4], query[5]]);
    let response_questions = u16::from_be_bytes([response[4], response[5]]);
    if query_questions != 1 || response_questions != 1 {
        bail!("DNS message must contain exactly one question");
    }
    let query_question = parse_dns_question(query)?;
    let response_question = parse_dns_question(response)?;
    if query_question.name != response_question.name
        || query_question.qtype != response_question.qtype
        || query_question.qclass != response_question.qclass
    {
        bail!("DNS response question mismatch");
    }
    Ok(truncated)
}

fn validate_dns_message_structure(message: &[u8]) -> Result<()> {
    if message.len() < 12 {
        bail!("DNS message is too short");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    let record_count = answer_count
        .checked_add(authority_count)
        .and_then(|count| count.checked_add(additional_count))
        .context("DNS resource record count overflow")?;
    for _ in 0..record_count {
        offset = skip_dns_record(message, offset)?.0;
    }
    if offset != message.len() {
        bail!("DNS message contains trailing bytes");
    }
    Ok(())
}

fn parse_answers(msg: &[u8], want_type: u16) -> Result<AddressAnswer> {
    if msg.len() < 12 {
        bail!("dns short");
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_name(msg, off)?;
        if off + 4 > msg.len() {
            bail!("truncated DNS question");
        }
        off += 4;
    }
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            bail!("truncated DNS answer header");
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            bail!("truncated DNS answer data");
        }
        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
        if rtype == want_type {
            if want_type == 1 && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    msg[off],
                    msg[off + 1],
                    msg[off + 2],
                    msg[off + 3],
                )));
            } else if want_type == 28 && rdlen == 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&msg[off..off + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
        }
        off += rdlen;
    }
    Ok(AddressAnswer {
        ips,
        ttl: min_ttl.map(|seconds| Duration::from_secs(u64::from(seconds))),
    })
}

async fn query_address_families<V4, V6>(v4: V4, v6: V6) -> Result<AddressAnswer>
where
    V4: std::future::Future<Output = Result<AddressAnswer>>,
    V6: std::future::Future<Output = Result<AddressAnswer>>,
{
    tokio::pin!(v4);
    tokio::pin!(v6);
    tokio::select! {
        v4_result = &mut v4 => {
            if v4_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v6).await {
                    Ok(v6_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "AAAA", "DNS family response grace elapsed; returning partial answer");
                        v4_result
                    }
                };
            }
            merge_address_results(v4_result, v6.await)
        }
        v6_result = &mut v6 => {
            if v6_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v4).await {
                    Ok(v4_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "A", "DNS family response grace elapsed; returning partial answer");
                        v6_result
                    }
                };
            }
            merge_address_results(v4.await, v6_result)
        }
    }
}

fn merge_address_results(
    v4: Result<AddressAnswer>,
    v6: Result<AddressAnswer>,
) -> Result<AddressAnswer> {
    match (v4, v6) {
        (Ok(v4), Ok(v6)) => Ok(merge_address_answers(v4, v6)),
        (Ok(v4), Err(_)) if !v4.ips.is_empty() => Ok(v4),
        (Err(_), Ok(v6)) if !v6.ips.is_empty() => Ok(v6),
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => Err(error),
        (Err(v4_error), Err(v6_error)) => {
            Err(v6_error.context(format!("A query also failed: {v4_error:#}")))
        }
    }
}

fn merge_address_answers(mut first: AddressAnswer, second: AddressAnswer) -> AddressAnswer {
    first.ips.extend(second.ips);
    first.ttl = match (first.ttl, second.ttl) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
        (None, None) => None,
    };
    first
}

fn skip_name(msg: &[u8], mut off: usize) -> Result<usize> {
    loop {
        if off >= msg.len() {
            bail!("dns name overflow");
        }
        let len = msg[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((len & 0x3f) as usize) << 8) | usize::from(msg[off + 1]);
            if pointer >= msg.len() {
                bail!("DNS name pointer exceeds message");
            }
            return Ok(off + 2);
        }
        if len & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let next = off + 1 + len as usize;
        if next > msg.len() {
            bail!("DNS name exceeds message");
        }
        off = next;
    }
}

#[cfg(test)]
mod tests;
