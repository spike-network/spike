//! Shared HTTP/3 CONNECT transport and pooled QUIC/H3 sessions.
//!
//! TrustTunnel and MASQUE both need a long-lived HTTP/3 control connection
//! with independent request streams. This module owns QUIC/TLS setup, the H3
//! driver lifecycle, bounded session reuse, and a byte-stream adapter for an
//! accepted CONNECT response body.

use crate::connect_udp::{
    DEFAULT_CONTEXT_ID, decode_http_datagram, default_connect_udp_path, encode_http_datagram,
};
use crate::ecn_udp::EcnUdpSocket;
use crate::port_hopping::{PortHoppingConfig, PortHoppingSchedule, PortHoppingUdp};
use crate::proxy_headers::{self, ProxyHeader};
use crate::quinn_datagram::PolicyUdpSocket;
use crate::resolver::Resolver;
use crate::session::{PoolFailure, PoolTelemetry, SessionCache};
use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::{Buf, Bytes};
use h3::ConnectionState as _;
use http::Request;
use quinn::crypto::rustls::QuicClientConfig;
use spike_transport::{
    AnyStream, DialOptions, EcnMode, InterfaceBinding, IpVersion, PolicyDatagram,
    TlsClientIdentity, bind_udp_socket_std, cached_tls_config_alpn_with_identity, resolve_sni,
};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::sync::PollSender;
use tracing::debug;

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type H3RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type H3SendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3RecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
/// Future returned by a policy-owned UDP datagram factory.
pub type PolicyDatagramFuture =
    Pin<Box<dyn Future<Output = Result<PolicyDatagram>> + Send + 'static>>;
/// Repeatable, no-argument factory for policy-owned UDP datagrams.
pub type PolicyDatagramDial = Arc<dyn Fn() -> PolicyDatagramFuture + Send + Sync + 'static>;

const MAX_CACHED_SESSIONS: usize = 128;
const MAX_SESSIONS_PER_POOL: usize = 16;
const DEFAULT_MAX_STREAMS: usize = 128;
const POLICY_QUIC_MTU: u16 = 1200;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const MAX_STREAM_WRITE_CHUNK: usize = 64 * 1024;
const DATAGRAM_FLOW_CHANNEL_CAPACITY: usize = 64;
const SETTINGS_POLL_INTERVAL: Duration = Duration::from_millis(10);
const SETTINGS_WAIT_LIMIT: Duration = Duration::from_secs(2);
const POOLED_OPEN_TIMEOUT: Duration = Duration::from_secs(1);
const SESSION_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(not(test))]
const SURPLUS_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const SURPLUS_SESSION_IDLE_TIMEOUT: Duration = Duration::from_millis(50);

#[cfg(test)]
fn test_telemetry() -> &'static PoolTelemetry {
    static TELEMETRY: PoolTelemetry = PoolTelemetry::new(
        "h3-connect",
        MAX_CACHED_SESSIONS,
        MAX_SESSIONS_PER_POOL,
        true,
    );
    &TELEMETRY
}

#[cfg(test)]
fn test_resolver() -> Resolver {
    Arc::new(|host, port, _opts| {
        Box::pin(async move {
            let address = host
                .parse()
                .map(|ip| SocketAddr::new(ip, port))
                .map_err(|error| anyhow::anyhow!("test resolver: {error}"))?;
            Ok(vec![address])
        })
    })
}

type DatagramFlows = Arc<RwLock<HashMap<u64, mpsc::Sender<Result<Bytes, String>>>>>;

#[derive(Debug, thiserror::Error)]
#[error("HTTP/3 CONNECT failed: {0}")]
struct ConnectStatusError(http::StatusCode);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// Configuration for an HTTP/3 CONNECT or CONNECT-UDP session.
pub struct H3ConnectConfig {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub client_identity: Option<Arc<TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    pub headers: Option<String>,
    pub max_streams: usize,
    pub alpn: Vec<String>,
    pub port_hopping: Option<PortHoppingConfig>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct H3SessionKey {
    scope: String,
    config: H3ConnectConfig,
    ipv6: bool,
    ip_version: IpVersion,
    interface: Option<InterfaceBinding>,
    ecn: EcnMode,
    policy_transport: bool,
}

struct H3Session {
    sender: H3Sender,
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
    datagram_driver: tokio::task::JoinHandle<()>,
    datagram_flows: DatagramFlows,
    dead: Arc<AtomicBool>,
    retiring: AtomicBool,
    users: AtomicUsize,
    usage_epoch: AtomicU64,
    pool_generation: AtomicU64,
    surplus_reap_scheduled: AtomicBool,
    streams: Arc<Semaphore>,
    stream_capacity: usize,
    headers: Vec<ProxyHeader>,
    authorization: Option<http::HeaderValue>,
    port_hopping: Option<PortHoppingSchedule>,
    telemetry: &'static PoolTelemetry,
}

impl Drop for H3Session {
    fn drop(&mut self) {
        self.telemetry.session_closed();
        self.retire("session dropped");
        self.driver.abort();
        self.datagram_driver.abort();
    }
}

struct H3SessionPool {
    sessions: AsyncMutex<VecDeque<Arc<H3Session>>>,
    creation: AsyncMutex<()>,
    generation: AtomicU64,
    telemetry: &'static PoolTelemetry,
    resolver: Resolver,
}

impl H3SessionPool {
    fn new(telemetry: &'static PoolTelemetry, resolver: Resolver) -> Self {
        Self {
            sessions: AsyncMutex::new(VecDeque::new()),
            creation: AsyncMutex::new(()),
            generation: AtomicU64::new(0),
            telemetry,
            resolver,
        }
    }
}

/// H3 CONNECT and CONNECT-UDP client owner.
pub struct H3Client {
    sessions: SessionCache<H3SessionKey, H3SessionPool>,
    telemetry: &'static PoolTelemetry,
    resolver: Resolver,
}

impl H3Client {
    /// Create an H3 owner with caller-provided pool telemetry and resolver.
    pub fn new(telemetry: &'static PoolTelemetry, resolver: Resolver) -> Self {
        Self {
            sessions: SessionCache::new(MAX_CACHED_SESSIONS, telemetry),
            telemetry,
            resolver,
        }
    }

    /// Drop cached pools whose runtime scope starts with `prefix`.
    pub fn clear_session_scopes(&self, prefix: &str) {
        self.sessions.retain(|key| !key.scope.starts_with(prefix));
    }
}

/// Build an HTTP/3 CONNECT request for a target authority.
pub fn tcp_connect_request(
    target_host: &str,
    target_port: u16,
    user_agent: Option<&str>,
) -> Result<Request<()>> {
    let authority = format_authority(target_host, target_port);
    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{authority}/"));
    if let Some(user_agent) = user_agent {
        request = request.header(http::header::USER_AGENT, user_agent);
    }
    request.body(()).context("build HTTP/3 CONNECT request")
}

fn connect_udp_request(
    config: &H3ConnectConfig,
    target_host: &str,
    target_port: u16,
) -> Result<Request<()>> {
    let authority = format_authority(&config.server, config.port);
    let path = default_connect_udp_path(target_host, target_port);
    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{authority}{path}"))
        .header("capsule-protocol", "?1")
        .body(())
        .context("build HTTP/3 CONNECT-UDP request")?;
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_UDP);
    Ok(request)
}

fn format_authority(host: &str, port: u16) -> String {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl H3Client {
    /// Open a CONNECT stream, optionally over a supplied policy datagram.
    pub async fn open_stream(
        &self,
        config: &H3ConnectConfig,
        scope: &str,
        request: Request<()>,
        opts: DialOptions,
        datagram: Option<PolicyDatagram>,
    ) -> Result<AnyStream> {
        let policy_transport = datagram.is_some();
        let key = H3SessionKey {
            scope: scope.to_string(),
            config: config.clone(),
            ipv6: opts.ipv6,
            ip_version: opts.ip_version,
            interface: opts.interface,
            ecn: opts.ecn,
            policy_transport,
        };
        let (_, pool) = self
            .sessions
            .get_or_try_init(key, || async {
                Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                    self.telemetry,
                    Arc::clone(&self.resolver),
                )))
            })
            .await?;
        pool.open_stream(config, request, opts, datagram, policy_transport)
            .await
            .map(AnyStream::new)
    }
}

impl H3Client {
    /// Open a CONNECT-UDP flow, optionally using a policy datagram factory.
    pub async fn open_connect_udp(
        &self,
        config: &H3ConnectConfig,
        scope: &str,
        target_host: &str,
        target_port: u16,
        opts: DialOptions,
        dial: Option<PolicyDatagramDial>,
    ) -> Result<H3ConnectUdp> {
        let policy_transport = dial.is_some();
        let key = H3SessionKey {
            scope: scope.to_string(),
            config: config.clone(),
            ipv6: opts.ipv6,
            ip_version: opts.ip_version,
            interface: opts.interface,
            ecn: opts.ecn,
            policy_transport,
        };
        let (_, pool) = self
            .sessions
            .get_or_try_init(key, || async {
                Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                    self.telemetry,
                    Arc::clone(&self.resolver),
                )))
            })
            .await?;
        let request = connect_udp_request(config, target_host, target_port)?;
        pool.open_connect_udp(config, request, opts, None, dial.as_ref(), policy_transport)
            .await
    }
}

#[cfg(test)]
fn test_client() -> &'static H3Client {
    static CLIENT: OnceLock<H3Client> = OnceLock::new();
    CLIENT.get_or_init(|| H3Client::new(test_telemetry(), test_resolver()))
}

#[cfg(test)]
async fn open_stream(
    config: &H3ConnectConfig,
    scope: &str,
    request: Request<()>,
    opts: DialOptions,
) -> Result<AnyStream> {
    test_client()
        .open_stream(config, scope, request, opts, None)
        .await
}

#[cfg(test)]
async fn open_connect_udp(
    config: &H3ConnectConfig,
    scope: &str,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
) -> Result<H3ConnectUdp> {
    test_client()
        .open_connect_udp(config, scope, target_host, target_port, opts, None)
        .await
}

#[cfg(test)]
async fn open_connect_udp_over_policy_dial(
    config: &H3ConnectConfig,
    scope: &str,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
    dial: PolicyDatagramDial,
) -> Result<H3ConnectUdp> {
    test_client()
        .open_connect_udp(config, scope, target_host, target_port, opts, Some(dial))
        .await
}

#[cfg(test)]
async fn open_stream_over_policy(
    config: &H3ConnectConfig,
    scope: &str,
    request: Request<()>,
    opts: DialOptions,
    datagram: PolicyDatagram,
) -> Result<AnyStream> {
    test_client()
        .open_stream(config, scope, request, opts, Some(datagram))
        .await
}

impl H3SessionPool {
    async fn open_stream(
        self: &Arc<Self>,
        config: &H3ConnectConfig,
        request: Request<()>,
        opts: DialOptions,
        datagram: Option<PolicyDatagram>,
        policy_transport: bool,
    ) -> Result<H3ConnectStream> {
        let retry_request = clone_request(&request)?;
        let retry_on_replacement = clone_request(&request)?;
        let mut datagram = datagram;
        let (session, permit, reused) = self
            .reserve_or_connect(config, opts, &mut datagram, None, policy_transport)
            .await?;
        let open_timeout = session_open_timeout(opts.timeout, reused);
        match session
            .open_stream(request, permit, open_timeout, Arc::downgrade(self))
            .await
        {
            Ok(stream) => Ok(stream),
            Err(error) if error.downcast_ref::<ConnectStatusError>().is_some() => {
                if !session.alive() {
                    self.remove(&session).await;
                }
                Err(error)
            }
            Err(error) => {
                self.invalidate_transport_generation(&session).await;
                let (replacement, permit, reused) = self
                    .reserve_or_connect(config, opts, &mut datagram, None, policy_transport)
                    .await?;
                let open_timeout = session_open_timeout(opts.timeout, reused);
                let replacement_error = match replacement
                    .open_stream(retry_request, permit, open_timeout, Arc::downgrade(self))
                    .await
                {
                    Ok(stream) => return Ok(stream),
                    Err(replacement_error)
                        if replacement_error
                            .downcast_ref::<ConnectStatusError>()
                            .is_some() =>
                    {
                        if !replacement.alive() {
                            self.remove(&replacement).await;
                        }
                        return Err(replacement_error)
                            .with_context(|| format!("HTTP/3 replacement after: {error:#}"));
                    }
                    Err(replacement_error) => replacement_error,
                };
                if policy_transport {
                    if !replacement.alive() {
                        self.invalidate_transport_generation(&replacement).await;
                        return Err(replacement_error)
                            .with_context(|| format!("HTTP/3 replacement after: {error:#}"));
                    }

                    let retry_permit = Arc::clone(&replacement.streams)
                        .try_acquire_owned()
                        .context("reserve HTTP/3 replacement request retry capacity")?;
                    let retry_timeout = session_open_timeout(opts.timeout, true);
                    return match replacement
                        .open_stream(
                            retry_on_replacement,
                            retry_permit,
                            retry_timeout,
                            Arc::downgrade(self),
                        )
                        .await
                    {
                        Ok(stream) => Ok(stream),
                        Err(retry_error) => {
                            if retry_error.downcast_ref::<ConnectStatusError>().is_none() {
                                self.invalidate_transport_generation(&replacement).await;
                            } else if !replacement.alive() {
                                self.remove(&replacement).await;
                            }
                            Err(retry_error).with_context(|| {
                                format!(
                                    "HTTP/3 replacement request retry after: {error:#}; replacement failed: {replacement_error:#}"
                                )
                            })
                        }
                    };
                }

                self.invalidate_transport_generation(&replacement).await;
                let mut no_datagram = None;
                let (retry_session, retry_permit, _) = self
                    .reserve_or_connect(config, opts, &mut no_datagram, None, false)
                    .await
                    .with_context(|| {
                        format!(
                            "HTTP/3 second replacement after: {error:#}; replacement failed: {replacement_error:#}"
                        )
                    })?;
                let retry_timeout = session_open_timeout(opts.timeout, true);
                match retry_session
                    .open_stream(
                        retry_on_replacement,
                        retry_permit,
                        retry_timeout,
                        Arc::downgrade(self),
                    )
                    .await
                {
                    Ok(stream) => Ok(stream),
                    Err(retry_error) => {
                        if retry_error.downcast_ref::<ConnectStatusError>().is_none() {
                            self.invalidate_transport_generation(&retry_session).await;
                        } else if !retry_session.alive() {
                            self.remove(&retry_session).await;
                        }
                        Err(retry_error).with_context(|| {
                            format!(
                                "HTTP/3 second replacement request after: {error:#}; replacement failed: {replacement_error:#}"
                            )
                        })
                    }
                }
            }
        }
    }

    async fn open_connect_udp(
        self: &Arc<Self>,
        config: &H3ConnectConfig,
        request: Request<()>,
        opts: DialOptions,
        datagram: Option<PolicyDatagram>,
        datagram_dial: Option<&PolicyDatagramDial>,
        policy_transport: bool,
    ) -> Result<H3ConnectUdp> {
        let retry_request = clone_request(&request)?;
        let mut datagram = datagram;
        let (session, permit, reused) = self
            .reserve_or_connect(config, opts, &mut datagram, datagram_dial, policy_transport)
            .await?;
        let open_timeout = session_open_timeout(opts.timeout, reused);
        match session
            .open_connect_udp(request, permit, open_timeout, Arc::downgrade(self))
            .await
        {
            Ok(flow) => Ok(flow),
            Err(error) if error.downcast_ref::<ConnectStatusError>().is_some() => {
                if !session.alive() {
                    self.remove(&session).await;
                }
                Err(error)
            }
            Err(error) => {
                self.invalidate_transport_generation(&session).await;
                let (replacement, permit, reused) = self
                    .reserve_or_connect(
                        config,
                        opts,
                        &mut datagram,
                        datagram_dial,
                        policy_transport,
                    )
                    .await?;
                let open_timeout = session_open_timeout(opts.timeout, reused);
                match replacement
                    .open_connect_udp(retry_request, permit, open_timeout, Arc::downgrade(self))
                    .await
                {
                    Ok(flow) => Ok(flow),
                    Err(replacement_error)
                        if replacement_error
                            .downcast_ref::<ConnectStatusError>()
                            .is_some() =>
                    {
                        if !replacement.alive() {
                            self.remove(&replacement).await;
                        }
                        Err(replacement_error).with_context(|| {
                            format!("HTTP/3 CONNECT-UDP replacement after: {error:#}")
                        })
                    }
                    Err(replacement_error) => {
                        self.invalidate_transport_generation(&replacement).await;
                        Err(replacement_error).with_context(|| {
                            format!("HTTP/3 CONNECT-UDP replacement after: {error:#}")
                        })
                    }
                }
            }
        }
    }

    async fn reserve_or_connect(
        self: &Arc<Self>,
        config: &H3ConnectConfig,
        opts: DialOptions,
        datagram: &mut Option<PolicyDatagram>,
        datagram_dial: Option<&PolicyDatagramDial>,
        policy_transport: bool,
    ) -> Result<(Arc<H3Session>, OwnedSemaphorePermit, bool)> {
        if let Some(reservation) = self.reserve_existing().await {
            return Ok((reservation.0, reservation.1, true));
        }

        let _creation = self.creation.lock().await;
        if let Some(reservation) = self.reserve_existing().await {
            return Ok((reservation.0, reservation.1, true));
        }

        let datagram = if policy_transport {
            match datagram.take() {
                Some(datagram) => Some(datagram),
                None => Some(
                    datagram_dial
                        .context("HTTP/3 policy transport needs a fresh underlying datagram")?(
                    )
                    .await?,
                ),
            }
        } else {
            None
        };

        let generation = self.generation.load(Ordering::Acquire);
        let telemetry = self.telemetry;
        telemetry.record_miss();
        let session = Arc::new(
            H3Session::connect_with(
                config,
                opts,
                datagram,
                policy_transport,
                self.telemetry,
                &self.resolver,
            )
            .await
            .inspect_err(|_| {
                telemetry.record_failure(PoolFailure::Connect);
            })?,
        );
        telemetry.record_created();
        telemetry.session_opened();
        session.pool_generation.store(generation, Ordering::Release);
        let permit = Arc::clone(&session.streams)
            .try_acquire_owned()
            .context("reserve new HTTP/3 stream capacity")?;
        let mut sessions = self.sessions.lock().await;
        if sessions.len() >= MAX_SESSIONS_PER_POOL {
            telemetry.record_eviction();
        }
        push_bounded(&mut sessions, Arc::clone(&session), MAX_SESSIONS_PER_POOL);
        Ok((session, permit, false))
    }

    async fn reserve_existing(&self) -> Option<(Arc<H3Session>, OwnedSemaphorePermit)> {
        let mut sessions = self.sessions.lock().await;
        let count = sessions.len();
        for _ in 0..count {
            let session = sessions.pop_front()?;
            if !session.alive() {
                continue;
            }
            let permit = Arc::clone(&session.streams).try_acquire_owned().ok();
            let selected = Arc::clone(&session);
            sessions.push_back(session);
            if let Some(permit) = permit {
                self.telemetry.record_reuse();
                return Some((selected, permit));
            }
        }
        None
    }

    async fn remove(&self, target: &Arc<H3Session>) {
        // A failed pooled request can have concurrent users holding the same
        // Arc. Removing only the cache entry leaves Quinn's endpoint alive
        // until its idle timeout, so every reference restart can accumulate a
        // new generation of UDP sockets. Close the invalid transport first;
        // all concurrent users then fail promptly and rebuild from the pool.
        target.retire_when_idle();
        self.sessions
            .lock()
            .await
            .retain(|session| !Arc::ptr_eq(session, target));
    }

    async fn invalidate_transport_generation(&self, failed: &Arc<H3Session>) {
        self.telemetry.record_rebuild();
        self.telemetry.record_failure(PoolFailure::Stale);
        let failed_generation = failed.pool_generation.load(Ordering::Acquire);
        let stale = {
            let _creation = self.creation.lock().await;
            if self
                .generation
                .compare_exchange(
                    failed_generation,
                    failed_generation.wrapping_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                failed.retire_when_idle();
                return;
            }

            let mut sessions = self.sessions.lock().await;
            let mut retained = VecDeque::with_capacity(sessions.len());
            let mut stale = Vec::new();
            while let Some(session) = sessions.pop_front() {
                if session.pool_generation.load(Ordering::Acquire) == failed_generation {
                    stale.push(session);
                } else {
                    retained.push_back(session);
                }
            }
            *sessions = retained;
            stale
        };

        for session in stale {
            session.retire_when_idle();
        }
        failed.retire_when_idle();
    }

    fn schedule_surplus_reap(self: &Arc<Self>, session: Arc<H3Session>, usage_epoch: u64) {
        if session
            .surplus_reap_scheduled
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let pool = Arc::downgrade(self);
        let Ok(_runtime) = tokio::runtime::Handle::try_current() else {
            session
                .surplus_reap_scheduled
                .store(false, Ordering::Release);
            return;
        };
        spike_transport::tasks::spawn(async move {
            tokio::time::sleep(SURPLUS_SESSION_IDLE_TIMEOUT).await;
            session
                .surplus_reap_scheduled
                .store(false, Ordering::Release);
            if session.usage_epoch.load(Ordering::Acquire) != usage_epoch {
                if session.fully_idle()
                    && let Some(pool) = pool.upgrade()
                {
                    let next_epoch = session.usage_epoch.load(Ordering::Acquire);
                    pool.schedule_surplus_reap(session, next_epoch);
                }
                return;
            }
            if session.fully_idle()
                && let Some(pool) = pool.upgrade()
            {
                pool.retire_surplus_idle(&session).await;
            }
        });
    }

    async fn retire_surplus_idle(&self, target: &Arc<H3Session>) {
        let mut sessions = self.sessions.lock().await;
        let target_is_pooled = sessions.iter().any(|session| Arc::ptr_eq(session, target));
        let another_live = sessions
            .iter()
            .any(|session| !Arc::ptr_eq(session, target) && session.alive());
        if target_is_pooled && target.alive() && target.fully_idle() && another_live {
            target.retire("surplus pooled HTTP/3 session idle");
        }
        sessions.retain(|session| session.alive());
    }
}

fn push_bounded<T>(queue: &mut VecDeque<T>, value: T, capacity: usize) {
    debug_assert!(capacity > 0);
    while queue.len() >= capacity {
        queue.pop_front();
    }
    queue.push_back(value);
}

fn session_open_timeout(caller_timeout: Duration, reused: bool) -> Duration {
    if reused {
        caller_timeout.min(POOLED_OPEN_TIMEOUT)
    } else {
        caller_timeout
    }
}

fn clone_request(request: &Request<()>) -> Result<Request<()>> {
    let mut clone = Request::builder()
        .method(request.method())
        .version(request.version())
        .uri(request.uri())
        .body(())
        .context("clone HTTP/3 request")?;
    *clone.headers_mut() = request.headers().clone();
    if let Some(protocol) = request.extensions().get::<h3::ext::Protocol>().copied() {
        clone.extensions_mut().insert(protocol);
    }
    Ok(clone)
}

impl H3Session {
    async fn connect_with(
        config: &H3ConnectConfig,
        opts: DialOptions,
        datagram: Option<PolicyDatagram>,
        policy_transport: bool,
        telemetry: &'static PoolTelemetry,
        resolver: &Resolver,
    ) -> Result<Self> {
        let hopping = config
            .port_hopping
            .as_ref()
            .map(PortHoppingConfig::paused_schedule);
        let port = hopping
            .as_ref()
            .map(|schedule| schedule.current_port())
            .unwrap_or(config.port);
        let peer = if policy_transport {
            policy_peer(&config.server, port, opts)?
        } else {
            resolve_addr(resolver, &config.server, port, opts).await?
        };
        let (server_name, disable_sni) = resolve_sni(&config.server, config.sni.as_deref());
        let socket = datagram.map(|datagram| {
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, config.server.clone(), peer);
            socket
        });
        let mut endpoint = make_endpoint(socket, peer, hopping.clone(), opts)?;
        endpoint.set_default_client_config(make_client_config(
            config,
            disable_sni,
            policy_transport,
        )?);
        let connection = endpoint
            .connect(peer, server_name)
            .with_context(|| format!("set up HTTP/3 connection to {peer}"))?
            .await
            .with_context(|| format!("HTTP/3 QUIC handshake with {server_name} at {peer}"))?;

        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (mut driver, sender) = builder
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .context("initialize HTTP/3 client")?;
        let dead = Arc::new(AtomicBool::new(false));
        let driver_dead = Arc::clone(&dead);
        let driver = spike_transport::tasks::spawn(async move {
            let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
            driver_dead.store(true, Ordering::Release);
            debug!(%error, "HTTP/3 CONNECT driver stopped");
        });
        let datagram_flows = Arc::new(RwLock::new(HashMap::new()));
        let datagram_driver =
            spawn_datagram_driver(connection.clone(), Arc::clone(&datagram_flows));
        let stream_capacity = if config.max_streams == 0 {
            DEFAULT_MAX_STREAMS
        } else {
            config.max_streams
        };
        Ok(Self {
            sender,
            connection,
            _endpoint: endpoint,
            driver,
            datagram_driver,
            datagram_flows,
            dead,
            retiring: AtomicBool::new(false),
            users: AtomicUsize::new(0),
            usage_epoch: AtomicU64::new(0),
            pool_generation: AtomicU64::new(0),
            surplus_reap_scheduled: AtomicBool::new(false),
            streams: Arc::new(Semaphore::new(stream_capacity)),
            stream_capacity,
            headers: proxy_headers::parse_and_expand(config.headers.as_deref())?,
            authorization: config.username.as_deref().map(|username| {
                let credentials =
                    format!("{username}:{}", config.password.as_deref().unwrap_or(""));
                let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
                http::HeaderValue::from_str(&format!("Basic {encoded}"))
                    .expect("base64 credentials always form a valid header")
            }),
            port_hopping: hopping,
            telemetry,
        })
    }

    fn alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
            && !self.retiring.load(Ordering::Acquire)
            && self.connection.close_reason().is_none()
    }

    async fn open_stream(
        self: &Arc<Self>,
        mut request: Request<()>,
        permit: OwnedSemaphorePermit,
        timeout: Duration,
        pool: Weak<H3SessionPool>,
    ) -> Result<H3ConnectStream> {
        self.apply_request_headers(&mut request)?;
        let session = H3SessionLease::acquire(Arc::clone(self), pool)?;
        let mut sender = self.sender.clone();
        let mut request_stream =
            match tokio::time::timeout(timeout, sender.send_request(request)).await {
                Ok(result) => result.context("send HTTP/3 CONNECT request")?,
                Err(_) => {
                    anyhow::bail!("HTTP/3 CONNECT request timed out after {timeout:?}");
                }
            };
        let response = match tokio::time::timeout(timeout, request_stream.recv_response()).await {
            Ok(result) => result.context("receive HTTP/3 CONNECT response")?,
            Err(_) => {
                anyhow::bail!("HTTP/3 CONNECT response timed out after {timeout:?}");
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            self.retire("proxy authentication rejected");
        }
        if !response.status().is_success() {
            return Err(ConnectStatusError(response.status()).into());
        }
        self.activate_port_hopping();
        Ok(H3ConnectStream::new(request_stream, permit, session))
    }

    async fn open_connect_udp(
        self: &Arc<Self>,
        mut request: Request<()>,
        permit: OwnedSemaphorePermit,
        timeout: Duration,
        pool: Weak<H3SessionPool>,
    ) -> Result<H3ConnectUdp> {
        self.apply_request_headers(&mut request)?;
        let session = H3SessionLease::acquire(Arc::clone(self), pool)?;
        let mut sender = self.sender.clone();
        let mut request_stream =
            match tokio::time::timeout(timeout, sender.send_request(request)).await {
                Ok(result) => result.context("send HTTP/3 CONNECT-UDP request")?,
                Err(_) => {
                    anyhow::bail!("HTTP/3 CONNECT-UDP request timed out after {timeout:?}");
                }
            };
        let quarter_stream_id = request_stream.id().index();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_FLOW_CHANNEL_CAPACITY);
        self.datagram_flows
            .write()
            .expect("HTTP/3 datagram flow registry poisoned")
            .insert(quarter_stream_id, datagram_tx.clone());

        let response = match tokio::time::timeout(timeout, request_stream.recv_response()).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                self.remove_datagram_flow(quarter_stream_id);
                return Err(error).context("receive HTTP/3 CONNECT-UDP response");
            }
            Err(_) => {
                self.remove_datagram_flow(quarter_stream_id);
                anyhow::bail!("HTTP/3 CONNECT-UDP response timed out after {timeout:?}");
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            self.retire("proxy authentication rejected");
        }
        if !response.status().is_success() {
            self.remove_datagram_flow(quarter_stream_id);
            return Err(ConnectStatusError(response.status()).into());
        }
        if let Err(error) = self.wait_for_datagram_support(timeout).await {
            self.remove_datagram_flow(quarter_stream_id);
            return Err(error);
        }
        self.activate_port_hopping();
        let control_task = spike_transport::tasks::spawn(async move {
            loop {
                match request_stream.recv_data().await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        let _ = datagram_tx
                            .send(Err("HTTP/3 CONNECT-UDP stream closed".to_string()))
                            .await;
                        return;
                    }
                    Err(error) => {
                        let _ = datagram_tx.send(Err(error.to_string())).await;
                        return;
                    }
                }
            }
        });
        Ok(H3ConnectUdp {
            guard: Arc::new(H3DatagramFlow {
                quarter_stream_id,
                session,
                _permit: permit,
                control_task,
            }),
            receiver: datagram_rx,
        })
    }

    fn apply_request_headers(&self, request: &mut Request<()>) -> Result<()> {
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(http::header::PROXY_AUTHORIZATION, authorization.clone());
        }
        for header in &self.headers {
            let name = http::header::HeaderName::from_bytes(header.name.as_bytes())
                .context("invalid configured HTTP/3 header name")?;
            let value = http::HeaderValue::from_str(&header.value)
                .context("invalid configured HTTP/3 header value")?;
            request.headers_mut().insert(name, value);
        }
        Ok(())
    }

    fn activate_port_hopping(&self) {
        if let Some(schedule) = &self.port_hopping {
            schedule.activate();
        }
    }

    fn retire(&self, reason: &'static str) {
        self.retiring.store(true, Ordering::Release);
        self.dead.store(true, Ordering::Release);
        self.connection
            .close(quinn::VarInt::from_u32(0x10c), reason.as_bytes());
    }

    fn retire_when_idle(&self) {
        self.retiring.store(true, Ordering::Release);
        if self.users.load(Ordering::Acquire) == 0 {
            self.connection.close(
                quinn::VarInt::from_u32(0x10c),
                b"pooled HTTP/3 session invalidated",
            );
        }
    }

    fn release_user(&self) -> Option<u64> {
        let previous = self.users.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "HTTP/3 session user count underflow");
        if previous == 1
            && (self.retiring.load(Ordering::Acquire) || self.dead.load(Ordering::Acquire))
        {
            self.connection.close(
                quinn::VarInt::from_u32(0x10c),
                b"retired HTTP/3 session became idle",
            );
        }
        (previous == 1).then(|| self.usage_epoch.fetch_add(1, Ordering::AcqRel) + 1)
    }

    fn fully_idle(&self) -> bool {
        self.users.load(Ordering::Acquire) == 0
            && self.streams.available_permits() == self.stream_capacity
    }

    async fn wait_for_datagram_support(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout.min(SETTINGS_WAIT_LIMIT);
        loop {
            if self.sender.settings().enable_datagram() {
                return Ok(());
            }
            if !self.alive() {
                anyhow::bail!("HTTP/3 connection closed before advertising H3_DATAGRAM");
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("MASQUE server did not advertise H3_DATAGRAM support");
            }
            tokio::time::sleep(SETTINGS_POLL_INTERVAL).await;
        }
    }

    fn remove_datagram_flow(&self, quarter_stream_id: u64) {
        self.datagram_flows
            .write()
            .expect("HTTP/3 datagram flow registry poisoned")
            .remove(&quarter_stream_id);
    }
}

fn spawn_datagram_driver(
    connection: quinn::Connection,
    flows: DatagramFlows,
) -> tokio::task::JoinHandle<()> {
    spike_transport::tasks::spawn(async move {
        loop {
            let datagram = match connection.read_datagram().await {
                Ok(datagram) => datagram,
                Err(error) => {
                    let message = format!("HTTP/3 datagram connection closed: {error}");
                    let senders = flows
                        .write()
                        .expect("HTTP/3 datagram flow registry poisoned")
                        .drain()
                        .map(|(_, sender)| sender)
                        .collect::<Vec<_>>();
                    for sender in senders {
                        let _ = sender.try_send(Err(message.clone()));
                    }
                    return;
                }
            };
            let (quarter_stream_id, context_id, payload) = match decode_http_datagram(&datagram) {
                Ok(decoded) => decoded,
                Err(error) => {
                    debug!(%error, "discarding malformed HTTP/3 datagram");
                    continue;
                }
            };
            if context_id != DEFAULT_CONTEXT_ID {
                debug!(context_id, "discarding unregistered CONNECT-UDP context");
                continue;
            }
            let sender = flows
                .read()
                .expect("HTTP/3 datagram flow registry poisoned")
                .get(&quarter_stream_id)
                .cloned();
            if let Some(sender) = sender {
                let _ = sender.try_send(Ok(Bytes::copy_from_slice(payload)));
            }
        }
    })
}

struct H3DatagramFlow {
    quarter_stream_id: u64,
    session: H3SessionLease,
    _permit: OwnedSemaphorePermit,
    control_task: tokio::task::JoinHandle<()>,
}

impl Drop for H3DatagramFlow {
    fn drop(&mut self) {
        self.session.remove_datagram_flow(self.quarter_stream_id);
        self.control_task.abort();
    }
}

/// Opaque HTTP/3 CONNECT-UDP flow handle.
pub struct H3ConnectUdp {
    guard: Arc<H3DatagramFlow>,
    receiver: mpsc::Receiver<Result<Bytes, String>>,
}

impl H3ConnectUdp {
    /// Split the flow into independent sending and receiving handles.
    pub fn split(self) -> (H3ConnectUdpSend, H3ConnectUdpRecv) {
        (
            H3ConnectUdpSend {
                guard: Arc::clone(&self.guard),
            },
            H3ConnectUdpRecv {
                _guard: self.guard,
                receiver: self.receiver,
            },
        )
    }
}

/// Sending half of an HTTP/3 CONNECT-UDP flow.
pub struct H3ConnectUdpSend {
    guard: Arc<H3DatagramFlow>,
}

impl H3ConnectUdpSend {
    /// Send one payload datagram through the flow.
    pub fn send_datagram(&self, payload: &[u8]) -> Result<()> {
        let datagram =
            encode_http_datagram(self.guard.quarter_stream_id, DEFAULT_CONTEXT_ID, payload)?;
        self.guard
            .session
            .connection
            .send_datagram(datagram)
            .context("send HTTP/3 CONNECT-UDP datagram")
    }
}

/// Receiving half of an HTTP/3 CONNECT-UDP flow.
pub struct H3ConnectUdpRecv {
    _guard: Arc<H3DatagramFlow>,
    receiver: mpsc::Receiver<Result<Bytes, String>>,
}

impl H3ConnectUdpRecv {
    /// Receive the next payload datagram from the flow.
    pub async fn recv_datagram(&mut self) -> Result<Vec<u8>> {
        match self.receiver.recv().await {
            Some(Ok(payload)) => Ok(payload.to_vec()),
            Some(Err(error)) => Err(anyhow::anyhow!(error)),
            None => anyhow::bail!("HTTP/3 CONNECT-UDP datagram receiver closed"),
        }
    }
}

fn make_endpoint(
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    peer: SocketAddr,
    hopping: Option<PortHoppingSchedule>,
    opts: DialOptions,
) -> Result<quinn::Endpoint> {
    let runtime = crate::runtime::default_runtime().context("no async runtime for HTTP/3")?;
    let policy_transport = socket.is_some();
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let socket = bind_udp_socket_std(peer.is_ipv6(), opts.for_peer(peer.ip()))
                .context("bind UDP socket for HTTP/3")?;
            runtime
                .wrap_udp_socket(socket)
                .context("wrap HTTP/3 UDP socket")?
        }
    };
    let socket = EcnUdpSocket::wrap(socket, opts.ecn);
    let socket = PortHoppingUdp::wrap(socket, peer, hopping);
    let mut endpoint_config = quinn::EndpointConfig::default();
    if policy_transport {
        endpoint_config
            .max_udp_payload_size(POLICY_QUIC_MTU)
            .context("configure HTTP/3 policy datagram receive MTU")?;
    }
    quinn::Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)
        .context("create HTTP/3 endpoint")
}

fn make_client_config(
    config: &H3ConnectConfig,
    disable_sni: bool,
    policy_transport: bool,
) -> Result<quinn::ClientConfig> {
    let alpn = if config.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        config
            .alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    };
    let tls = cached_tls_config_alpn_with_identity(
        config.skip_cert_verify,
        config.server_cert_fingerprint_sha256,
        &alpn,
        config.server_cert_verify_name.as_deref(),
        disable_sni,
        config.client_identity.as_deref(),
    )?;
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|error| anyhow::anyhow!("HTTP/3 TLS config: {error}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(SESSION_KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(
        SESSION_IDLE_TIMEOUT
            .try_into()
            .context("HTTP/3 session idle timeout is out of range")?,
    ));
    if policy_transport {
        transport
            .initial_mtu(POLICY_QUIC_MTU)
            .min_mtu(POLICY_QUIC_MTU)
            .mtu_discovery_config(None);
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

async fn resolve_addr(
    resolver: &Resolver,
    host: &str,
    port: u16,
    opts: DialOptions,
) -> Result<SocketAddr> {
    let addresses = resolver(host.to_string(), port, opts).await?;
    addresses
        .into_iter()
        .next()
        .with_context(|| format!("no address for {host}:{port}"))
}

fn policy_peer(host: &str, port: u16, opts: DialOptions) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !opts.ip_version.allows(ip, opts.ipv6) {
            anyhow::bail!("address blocked by the policy IP-family setting");
        }
        return Ok(SocketAddr::new(ip, port));
    }

    // Quinn needs a SocketAddr as the connection identity, but the policy UDP
    // adapter sends by the original hostname so the lower policy owns DNS.
    // A documentation-only address avoids leaking a redundant local lookup.
    Ok(SocketAddr::from(([192, 0, 2, 1], port)))
}

enum WriteMessage {
    Data(Bytes),
    Flush(oneshot::Sender<Result<(), String>>),
    Finish(oneshot::Sender<Result<(), String>>),
}

struct H3ConnectStream {
    writer: PollSender<WriteMessage>,
    reader: mpsc::Receiver<Result<Bytes, String>>,
    read_buffer: Bytes,
    write_task: tokio::task::JoinHandle<()>,
    read_task: tokio::task::JoinHandle<()>,
    flush_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_complete: bool,
    _permit: OwnedSemaphorePermit,
    _session: H3SessionLease,
}

impl H3ConnectStream {
    fn new(stream: H3RequestStream, permit: OwnedSemaphorePermit, session: H3SessionLease) -> Self {
        let (mut send, mut recv): (H3SendStream, H3RecvStream) = stream.split();
        let (write_tx, mut write_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let write_task = spike_transport::tasks::spawn(async move {
            while let Some(message) = write_rx.recv().await {
                match message {
                    WriteMessage::Data(data) => {
                        if send.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    WriteMessage::Flush(acknowledge) => {
                        let _ = acknowledge.send(Ok(()));
                    }
                    WriteMessage::Finish(acknowledge) => {
                        let result = send.finish().await.map_err(|error| error.to_string());
                        let _ = acknowledge.send(result);
                        return;
                    }
                }
            }
            let _ = send.finish().await;
        });
        let (read_tx, read_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let read_task = spike_transport::tasks::spawn(async move {
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut data)) => {
                        while data.has_remaining() {
                            let chunk = Bytes::copy_from_slice(data.chunk());
                            let length = chunk.len();
                            data.advance(length);
                            if read_tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(None) => return,
                    Err(error) => {
                        let _ = read_tx.send(Err(error.to_string())).await;
                        return;
                    }
                }
            }
        });
        Self {
            writer: PollSender::new(write_tx),
            reader: read_rx,
            read_buffer: Bytes::new(),
            write_task,
            read_task,
            flush_ack: None,
            shutdown_ack: None,
            shutdown_complete: false,
            _permit: permit,
            _session: session,
        }
    }
}

struct H3SessionLease {
    session: Arc<H3Session>,
    pool: Weak<H3SessionPool>,
}

impl H3SessionLease {
    fn acquire(session: Arc<H3Session>, pool: Weak<H3SessionPool>) -> Result<Self> {
        if !session.alive() {
            anyhow::bail!("HTTP/3 session retired before request registration");
        }
        session.usage_epoch.fetch_add(1, Ordering::AcqRel);
        if session.users.fetch_add(1, Ordering::AcqRel) == 0 {
            session.telemetry.active_opened();
        }
        if !session.alive() {
            if session.release_user().is_some() {
                session.telemetry.active_closed();
            }
            anyhow::bail!("HTTP/3 session retired during request registration");
        }
        Ok(Self { session, pool })
    }

    #[cfg(test)]
    fn session(&self) -> &Arc<H3Session> {
        &self.session
    }
}

impl std::ops::Deref for H3SessionLease {
    type Target = H3Session;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

impl Drop for H3SessionLease {
    fn drop(&mut self) {
        let Some(usage_epoch) = self.session.release_user() else {
            return;
        };
        self.session.telemetry.active_closed();
        if let Some(pool) = self.pool.upgrade() {
            pool.schedule_surplus_reap(Arc::clone(&self.session), usage_epoch);
        }
    }
}

fn poll_buffered_write(
    writer: &mut PollSender<WriteMessage>,
    cx: &mut TaskContext<'_>,
    buffer: &[u8],
) -> Poll<io::Result<usize>> {
    let length = buffer.len().min(MAX_STREAM_WRITE_CHUNK);
    match writer.poll_reserve(cx) {
        Poll::Ready(Ok(())) => match writer.send_item(WriteMessage::Data(Bytes::copy_from_slice(
            &buffer[..length],
        ))) {
            Ok(()) => Poll::Ready(Ok(length)),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            ))),
        },
        Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "HTTP/3 CONNECT writer stopped",
        ))),
        Poll::Pending => Poll::Pending,
    }
}

fn poll_write_ack(
    acknowledge: &mut Option<oneshot::Receiver<Result<(), String>>>,
    cx: &mut TaskContext<'_>,
) -> Poll<io::Result<()>> {
    let Some(receiver) = acknowledge.as_mut() else {
        return Poll::Ready(Ok(()));
    };
    match Pin::new(receiver).poll(cx) {
        Poll::Ready(Ok(Ok(()))) => {
            *acknowledge = None;
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Ok(Err(error))) => {
            *acknowledge = None;
            Poll::Ready(Err(io::Error::other(error)))
        }
        Poll::Ready(Err(_)) => {
            *acknowledge = None;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            )))
        }
        Poll::Pending => Poll::Pending,
    }
}

impl Drop for H3ConnectStream {
    fn drop(&mut self) {
        self.write_task.abort();
        self.read_task.abort();
    }
}

impl AsyncRead for H3ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buffer.is_empty() {
                let length = buffer.remaining().min(self.read_buffer.len());
                buffer.put_slice(&self.read_buffer.split_to(length));
                return Poll::Ready(Ok(()));
            }
            match self.reader.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => self.read_buffer = data,
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H3ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_ack.is_some() || self.shutdown_complete {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT stream is shut down",
            )));
        }
        poll_buffered_write(&mut self.writer, cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_ack.is_some() {
            let result = poll_write_ack(&mut self.shutdown_ack, cx);
            if matches!(&result, Poll::Ready(Ok(()))) {
                self.shutdown_complete = true;
            }
            return result;
        }
        loop {
            if self.flush_ack.is_some() {
                return poll_write_ack(&mut self.flush_ack, cx);
            }
            match self.writer.poll_reserve(cx) {
                Poll::Ready(Ok(())) => {
                    let (send, receive) = oneshot::channel();
                    if self.writer.send_item(WriteMessage::Flush(send)).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "HTTP/3 CONNECT writer stopped",
                        )));
                    }
                    self.flush_ack = Some(receive);
                }
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_ack.is_some() {
            let result = poll_write_ack(&mut self.shutdown_ack, cx);
            if matches!(&result, Poll::Ready(Ok(()))) {
                self.shutdown_complete = true;
            }
            return result;
        }
        match self.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let (send, receive) = oneshot::channel();
                if self.writer.send_item(WriteMessage::Finish(send)).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    )));
                }
                self.shutdown_ack = Some(receive);
                self.writer.close();
                self.poll_shutdown(cx)
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Response, StatusCode};
    use quinn::crypto::rustls::QuicServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_endpoint() -> quinn::Endpoint {
        let certified =
            rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn buffered_writer_accepts_multiple_frames_before_the_consumer_runs() {
        let (tx, mut rx) = mpsc::channel(2);
        let mut writer = PollSender::new(tx);

        let first = std::future::poll_fn(|cx| poll_buffered_write(&mut writer, cx, b"first"))
            .await
            .unwrap();
        let second = std::future::poll_fn(|cx| poll_buffered_write(&mut writer, cx, b"second"))
            .await
            .unwrap();

        assert_eq!(first, 5);
        assert_eq!(second, 6);
        match rx.recv().await.unwrap() {
            WriteMessage::Data(data) => assert_eq!(data, b"first".as_slice()),
            _ => panic!("expected first buffered DATA frame"),
        }
        match rx.recv().await.unwrap() {
            WriteMessage::Data(data) => assert_eq!(data, b"second".as_slice()),
            _ => panic!("expected second buffered DATA frame"),
        }
    }

    #[tokio::test]
    async fn reuses_one_h3_session_and_relays_connect_streams() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let connection_guard = connection.clone();
                let mut h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(connection))
                        .await
                        .unwrap();
                for expected in [b"first".as_slice(), b"second".as_slice()] {
                    let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                    let (request, mut stream) = resolver.resolve_request().await.unwrap();
                    assert_eq!(request.method(), Method::CONNECT);
                    assert_eq!(
                        request.uri().authority().unwrap(),
                        "target.example.test:443"
                    );
                    assert_eq!(
                        request.headers()[http::header::USER_AGENT],
                        "spike trust-tunnel"
                    );
                    assert_eq!(request.headers()["x-spike-test"], "reusable");
                    assert_eq!(
                        request.headers()[http::header::PROXY_AUTHORIZATION],
                        "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                    );
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                        .await
                        .unwrap();
                    let mut received = Vec::new();
                    while let Some(mut data) = stream.recv_data().await.unwrap() {
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            received.extend_from_slice(chunk);
                            let length = chunk.len();
                            data.advance(length);
                        }
                    }
                    assert_eq!(received, expected);
                    stream.send_data(Bytes::from(received)).await.unwrap();
                    stream.finish().await.unwrap();
                }
                (endpoint, connection_guard, h3)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: Some("mock-user".into()),
                password: Some("mock-pass".into()),
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: Some("X-Spike-Test: reusable".into()),
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            for payload in [b"first".as_slice(), b"second".as_slice()] {
                let request =
                    tcp_connect_request("target.example.test", 443, Some("spike trust-tunnel"))
                        .unwrap();
                let mut stream =
                    open_stream(&config, "h3-connect-test", request, DialOptions::default())
                        .await
                        .unwrap();
                stream.write_all(payload).await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
                let mut echoed = Vec::new();
                stream.read_to_end(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
            }
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 CONNECT reuse test timed out");
    }

    #[tokio::test]
    async fn removing_session_closes_transport_with_concurrent_owner() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (connected_tx, connected_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let connection_guard = connection.clone();
                let _h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(connection))
                        .await
                        .unwrap();
                connected_tx.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(2), connection_guard.closed())
                    .await
                    .expect("retired HTTP/3 transport stayed open");
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let session = Arc::new(
                H3Session::connect_with(
                    &config,
                    DialOptions::default(),
                    None,
                    false,
                    test_telemetry(),
                    &test_resolver(),
                )
                .await
                .unwrap(),
            );
            connected_rx.await.unwrap();

            let concurrent_owner = Arc::clone(&session);
            let pool = H3SessionPool::new(test_telemetry(), test_resolver());
            pool.sessions.lock().await.push_back(session);
            pool.remove(&concurrent_owner).await;

            server.await.unwrap();
            drop(concurrent_owner);
        })
        .await
        .expect("HTTP/3 retirement test timed out");
    }

    #[tokio::test]
    async fn invalidating_transport_generation_retires_pooled_siblings() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (ready_tx, ready_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let mut connections = Vec::new();
                let mut h3_connections = Vec::new();
                for _ in 0..2 {
                    let incoming = endpoint.accept().await.expect("client did not connect");
                    let connection = incoming.await.expect("QUIC handshake failed");
                    connections.push(connection.clone());
                    h3_connections.push(
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(
                            connection,
                        ))
                        .await
                        .unwrap(),
                    );
                }
                ready_tx.send(()).unwrap();
                for connection in &connections {
                    tokio::time::timeout(Duration::from_secs(2), connection.closed())
                        .await
                        .expect("invalidated HTTP/3 sibling stayed open");
                }
                (endpoint, h3_connections)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let first = Arc::new(
                H3Session::connect_with(
                    &config,
                    DialOptions::default(),
                    None,
                    false,
                    test_telemetry(),
                    &test_resolver(),
                )
                .await
                .unwrap(),
            );
            let second = Arc::new(
                H3Session::connect_with(
                    &config,
                    DialOptions::default(),
                    None,
                    false,
                    test_telemetry(),
                    &test_resolver(),
                )
                .await
                .unwrap(),
            );
            ready_rx.await.unwrap();

            let pool = H3SessionPool::new(test_telemetry(), test_resolver());
            pool.sessions
                .lock()
                .await
                .extend([Arc::clone(&first), Arc::clone(&second)]);
            pool.invalidate_transport_generation(&first).await;

            assert_eq!(pool.generation.load(Ordering::Acquire), 1);
            assert!(pool.sessions.lock().await.is_empty());
            assert!(!first.alive());
            assert!(!second.alive());
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 generation invalidation test timed out");
    }

    #[tokio::test]
    async fn retires_surplus_sessions_after_idle_grace() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (ready_tx, ready_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let mut connections = Vec::new();
                let mut h3_connections = Vec::new();
                for _ in 0..2 {
                    let incoming = endpoint.accept().await.expect("client did not connect");
                    let connection = incoming.await.expect("QUIC handshake failed");
                    connections.push(connection.clone());
                    h3_connections.push(
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(
                            connection,
                        ))
                        .await
                        .unwrap(),
                    );
                }
                ready_tx.send(()).unwrap();
                release_rx.await.unwrap();
                (endpoint, connections, h3_connections)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let first = Arc::new(
                H3Session::connect_with(
                    &config,
                    DialOptions::default(),
                    None,
                    false,
                    test_telemetry(),
                    &test_resolver(),
                )
                .await
                .unwrap(),
            );
            let second = Arc::new(
                H3Session::connect_with(
                    &config,
                    DialOptions::default(),
                    None,
                    false,
                    test_telemetry(),
                    &test_resolver(),
                )
                .await
                .unwrap(),
            );
            ready_rx.await.unwrap();

            let pool = Arc::new(H3SessionPool::new(test_telemetry(), test_resolver()));
            pool.sessions
                .lock()
                .await
                .extend([Arc::clone(&first), Arc::clone(&second)]);
            let first_lease =
                H3SessionLease::acquire(Arc::clone(&first), Arc::downgrade(&pool)).unwrap();
            let second_lease =
                H3SessionLease::acquire(Arc::clone(&second), Arc::downgrade(&pool)).unwrap();
            drop(second_lease);

            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if pool.sessions.lock().await.len() == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("surplus idle HTTP/3 session stayed pooled");
            assert!(first.alive());
            assert!(!second.alive());
            drop(first_lease);

            for session in pool.sessions.lock().await.drain(..) {
                session.retire("test cleanup");
            }
            release_tx.send(()).unwrap();
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 surplus retirement test timed out");
    }

    #[tokio::test]
    async fn rebuilds_h3_session_after_request_transport_failure() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let first = endpoint
                    .accept()
                    .await
                    .expect("first client did not connect")
                    .await
                    .expect("first QUIC handshake failed");
                let first_guard = first.clone();
                let mut first_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(first))
                        .await
                        .unwrap();
                let resolver = first_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing first CONNECT request");
                let _ = resolver.resolve_request().await.unwrap();
                first_guard.close(0_u32.into(), b"replace transport");
                drop(first_h3);

                let second = endpoint
                    .accept()
                    .await
                    .expect("replacement client did not connect")
                    .await
                    .expect("replacement QUIC handshake failed");
                let second_guard = second.clone();
                let mut second_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(second))
                        .await
                        .unwrap();
                let resolver = second_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing replacement CONNECT request");
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.method(), Method::CONNECT);
                stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                let mut received = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        received.extend_from_slice(chunk);
                        let length = chunk.len();
                        data.advance(length);
                    }
                }
                stream.send_data(Bytes::from(received)).await.unwrap();
                stream.finish().await.unwrap();
                (endpoint, second_guard, second_h3)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 1,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let request = tcp_connect_request("target.example.test", 443, None).unwrap();
            let mut stream = open_stream(
                &config,
                "h3-request-transport-rebuild-test",
                request,
                DialOptions::default(),
            )
            .await
            .unwrap();
            stream.write_all(b"replacement").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"replacement");
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 request transport recovery test timed out");
    }

    #[tokio::test]
    async fn stream_flush_reports_transport_shutdown() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (close_tx, close_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let connection_guard = connection.clone();
                let mut h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(connection))
                        .await
                        .unwrap();
                let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                close_rx.await.unwrap();
                connection_guard.close(0_u32.into(), b"close before DATA");
                tokio::time::sleep(Duration::from_millis(100)).await;
                (endpoint, connection_guard, h3, stream)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 1,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let request = tcp_connect_request("target.example.test", 443, None).unwrap();
            let mut stream = open_stream(
                &config,
                "h3-stream-write-failure-test",
                request,
                DialOptions::default(),
            )
            .await
            .unwrap();
            close_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let error = match stream.write_all(b"must fail").await {
                Ok(()) => stream.flush().await.unwrap_err(),
                Err(error) => error,
            };
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::Other
                ),
                "unexpected write error: {error}"
            );
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 CONNECT flush failure test timed out");
    }

    #[tokio::test]
    async fn pooled_request_timeout_preserves_established_streams() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let first = endpoint
                    .accept()
                    .await
                    .expect("first client did not connect")
                    .await
                    .expect("first QUIC handshake failed");
                let first_guard = first.clone();
                let mut first_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(first))
                        .await
                        .unwrap();
                let resolver = first_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing established CONNECT request");
                let (_, mut established) = resolver.resolve_request().await.unwrap();
                established
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                let established_task = tokio::spawn(async move {
                    let mut received = Vec::new();
                    while let Some(mut data) = established.recv_data().await.unwrap() {
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            received.extend_from_slice(chunk);
                            let length = chunk.len();
                            data.advance(length);
                        }
                    }
                    established.send_data(Bytes::from(received)).await.unwrap();
                    established.finish().await.unwrap();
                });

                let resolver = first_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing slow CONNECT request");
                let (_, slow) = resolver.resolve_request().await.unwrap();
                tokio::time::sleep(POOLED_OPEN_TIMEOUT + Duration::from_millis(250)).await;
                drop(slow);

                let replacement = endpoint
                    .accept()
                    .await
                    .expect("replacement client did not connect")
                    .await
                    .expect("replacement QUIC handshake failed");
                let replacement_guard = replacement.clone();
                let mut replacement_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(replacement))
                        .await
                        .unwrap();
                let resolver = replacement_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing replacement CONNECT request");
                let (_, mut replacement_stream) = resolver.resolve_request().await.unwrap();
                replacement_stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();

                established_task.await.unwrap();
                tokio::time::timeout(Duration::from_secs(2), first_guard.closed())
                    .await
                    .expect("retired HTTP/3 session stayed open after its last stream");
                (
                    endpoint,
                    first_guard,
                    first_h3,
                    replacement_guard,
                    replacement_h3,
                )
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let mut established = open_stream(
                &config,
                "h3-pooled-timeout-preserves-streams-test",
                tcp_connect_request("established.example.test", 443, None).unwrap(),
                DialOptions::default(),
            )
            .await
            .unwrap();
            let replacement_config = config.clone();
            let replacement = tokio::spawn(async move {
                open_stream(
                    &replacement_config,
                    "h3-pooled-timeout-preserves-streams-test",
                    tcp_connect_request("slow.example.test", 443, None).unwrap(),
                    DialOptions::default(),
                )
                .await
                .unwrap()
            })
            .await
            .unwrap();

            established.write_all(b"still-alive").await.unwrap();
            established.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            established.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"still-alive");
            drop(established);
            drop(replacement);
            server.await.unwrap();
        })
        .await
        .expect("pooled HTTP/3 timeout isolation test timed out");
    }

    #[tokio::test]
    async fn fresh_session_request_timeout_redials_direct_transport() {
        tokio::time::timeout(Duration::from_secs(4), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let first = endpoint
                    .accept()
                    .await
                    .expect("first client did not connect")
                    .await
                    .expect("first QUIC handshake failed");
                let first_guard = first.clone();
                let mut first_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(first))
                        .await
                        .unwrap();
                let resolver = first_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing first CONNECT request");
                let _ = resolver.resolve_request().await.unwrap();
                first_guard.close(0_u32.into(), b"replace transport");
                drop(first_h3);

                let replacement = endpoint
                    .accept()
                    .await
                    .expect("replacement client did not connect")
                    .await
                    .expect("replacement QUIC handshake failed");
                let replacement_guard = replacement.clone();
                let mut replacement_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(replacement))
                        .await
                        .unwrap();
                let resolver = replacement_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing slow replacement CONNECT request");
                let (_, slow) = resolver.resolve_request().await.unwrap();
                tokio::time::sleep(Duration::from_millis(350)).await;
                drop(slow);
                drop(replacement_h3);

                let retry = endpoint
                    .accept()
                    .await
                    .expect("retry client did not connect")
                    .await
                    .expect("retry QUIC handshake failed");
                let retry_guard = retry.clone();
                let mut retry_h3: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(retry))
                        .await
                        .unwrap();
                let resolver = retry_h3
                    .accept()
                    .await
                    .unwrap()
                    .expect("missing second replacement CONNECT request");
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                let mut received = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        received.extend_from_slice(chunk);
                        let length = chunk.len();
                        data.advance(length);
                    }
                }
                stream.send_data(Bytes::from(received)).await.unwrap();
                stream.finish().await.unwrap();
                (
                    endpoint,
                    first_guard,
                    replacement_guard,
                    retry_guard,
                    retry_h3,
                )
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 1,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let opts = DialOptions {
                timeout: Duration::from_millis(300),
                ..DialOptions::default()
            };
            let mut stream = open_stream(
                &config,
                "h3-fresh-request-retry-test",
                tcp_connect_request("target.example.test", 443, None).unwrap(),
                opts,
            )
            .await
            .unwrap();
            stream.write_all(b"replacement-retry").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"replacement-retry");
            server.await.unwrap();
        })
        .await
        .expect("fresh HTTP/3 redial test timed out");
    }

    #[tokio::test]
    async fn relays_connect_udp_over_http_datagrams() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (finished_tx, finished_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let datagram_connection = connection.clone();
                let mut builder = h3::server::builder();
                builder.enable_extended_connect(true).enable_datagram(true);
                let mut h3: h3::server::Connection<_, Bytes> = builder
                    .build(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                let mut streams = Vec::new();
                for expected_path in [
                    "/.well-known/masque/udp/dns.example.test/53/",
                    "/.well-known/masque/udp/time.example.test/123/",
                ] {
                    let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                    let (request, mut stream) = resolver.resolve_request().await.unwrap();
                    assert_eq!(request.method(), Method::CONNECT);
                    assert_eq!(
                        request.extensions().get::<h3::ext::Protocol>(),
                        Some(&h3::ext::Protocol::CONNECT_UDP)
                    );
                    assert_eq!(request.uri().path(), expected_path);
                    assert_eq!(request.headers()["capsule-protocol"], "?1");
                    assert_eq!(
                        request.headers()[http::header::PROXY_AUTHORIZATION],
                        "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                    );
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                        .await
                        .unwrap();
                    streams.push(stream);
                }

                let mut received = Vec::new();
                for _ in 0..2 {
                    let datagram = datagram_connection.read_datagram().await.unwrap();
                    let (quarter_stream_id, context_id, payload) =
                        crate::connect_udp::decode_http_datagram(&datagram).unwrap();
                    assert_eq!(context_id, 0);
                    received.push((quarter_stream_id, payload.to_vec()));
                }
                for (quarter_stream_id, payload) in received.into_iter().rev() {
                    let response = if payload == b"dns-query" {
                        b"dns-response".as_slice()
                    } else {
                        assert_eq!(payload, b"time-query");
                        b"time-response".as_slice()
                    };
                    datagram_connection
                        .send_datagram(
                            crate::connect_udp::encode_http_datagram(
                                quarter_stream_id,
                                0,
                                response,
                            )
                            .unwrap(),
                        )
                        .unwrap();
                }
                let _ = finished_rx.await;
                (endpoint, datagram_connection, h3, streams)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: Some("mock-user".into()),
                password: Some("mock-pass".into()),
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 0,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let dns_tunnel = open_connect_udp(
                &config,
                "masque-connect-udp-test",
                "dns.example.test",
                53,
                DialOptions::default(),
            )
            .await
            .unwrap();
            let time_tunnel = open_connect_udp(
                &config,
                "masque-connect-udp-test",
                "time.example.test",
                123,
                DialOptions::default(),
            )
            .await
            .unwrap();
            let session = Arc::clone(dns_tunnel.guard.session.session());
            assert_eq!(session.streams.available_permits(), DEFAULT_MAX_STREAMS - 2);
            assert_eq!(session.datagram_flows.read().unwrap().len(), 2);
            let (dns_writer, mut dns_reader) = dns_tunnel.split();
            let (time_writer, mut time_reader) = time_tunnel.split();
            dns_writer.send_datagram(b"dns-query").unwrap();
            time_writer.send_datagram(b"time-query").unwrap();
            assert_eq!(dns_reader.recv_datagram().await.unwrap(), b"dns-response");
            assert_eq!(time_reader.recv_datagram().await.unwrap(), b"time-response");
            drop(dns_writer);
            drop(dns_reader);
            drop(time_writer);
            drop(time_reader);
            assert!(session.datagram_flows.read().unwrap().is_empty());
            assert_eq!(session.streams.available_permits(), DEFAULT_MAX_STREAMS);
            let _ = finished_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 CONNECT-UDP test timed out");
    }

    #[test]
    fn session_queue_retains_only_the_newest_bounded_entries() {
        let mut queue = VecDeque::from([1, 2, 3]);
        push_bounded(&mut queue, 4, 3);
        assert_eq!(queue, VecDeque::from([2, 3, 4]));
    }

    #[tokio::test]
    async fn reuses_policy_datagram_session_across_connect_udp_flows() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let (finished_tx, finished_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let datagram_connection = connection.clone();
                let mut builder = h3::server::builder();
                builder.enable_extended_connect(true).enable_datagram(true);
                let mut h3: h3::server::Connection<_, Bytes> = builder
                    .build(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                let mut streams = Vec::new();
                for _ in 0..2 {
                    let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                    let (request, mut stream) = resolver.resolve_request().await.unwrap();
                    assert_eq!(
                        request.extensions().get::<h3::ext::Protocol>(),
                        Some(&h3::ext::Protocol::CONNECT_UDP)
                    );
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                        .await
                        .unwrap();
                    streams.push(stream);
                }

                for _ in 0..2 {
                    let datagram = datagram_connection.read_datagram().await.unwrap();
                    datagram_connection.send_datagram(datagram).unwrap();
                }
                let _ = finished_rx.await;
                (endpoint, datagram_connection, h3, streams)
            });

            let config = H3ConnectConfig {
                server: "proxy.example.test".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 0,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let dial_count = Arc::new(AtomicUsize::new(0));
            let dial: PolicyDatagramDial = Arc::new({
                let dial_count = Arc::clone(&dial_count);
                move || {
                    let dial_count = Arc::clone(&dial_count);
                    Box::pin(async move {
                        dial_count.fetch_add(1, Ordering::Relaxed);
                        PolicyDatagram::loopback_for_test().await
                    })
                }
            });
            let first = open_connect_udp_over_policy_dial(
                &config,
                "masque-policy-datagram-test",
                "dns.example.test",
                53,
                DialOptions::default(),
                Arc::clone(&dial),
            )
            .await
            .unwrap();
            let second = open_connect_udp_over_policy_dial(
                &config,
                "masque-policy-datagram-test",
                "time.example.test",
                123,
                DialOptions::default(),
                dial,
            )
            .await
            .unwrap();
            let (first_writer, mut first_reader) = first.split();
            let (second_writer, mut second_reader) = second.split();
            first_writer.send_datagram(b"first").unwrap();
            second_writer.send_datagram(b"second").unwrap();
            assert_eq!(first_reader.recv_datagram().await.unwrap(), b"first");
            assert_eq!(second_reader.recv_datagram().await.unwrap(), b"second");
            assert_eq!(dial_count.load(Ordering::Relaxed), 1);
            let _ = finished_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 policy datagram reuse test timed out");
    }

    #[tokio::test]
    async fn relays_connect_stream_over_policy_datagram() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let connection_guard = connection.clone();
                let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                let (request, mut stream) = resolver.resolve_request().await.unwrap();
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(
                    request.uri().authority().unwrap(),
                    "target.example.test:443"
                );
                stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                let mut received = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        received.extend_from_slice(chunk);
                        let length = chunk.len();
                        data.advance(length);
                    }
                }
                stream.send_data(Bytes::from(received)).await.unwrap();
                stream.finish().await.unwrap();
                (endpoint, connection_guard, h3)
            });

            let config = H3ConnectConfig {
                server: "proxy.example.test".into(),
                port: address.port(),
                username: None,
                password: None,
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 1,
                alpn: Vec::new(),
                port_hopping: None,
            };
            let request = tcp_connect_request("target.example.test", 443, None).unwrap();
            let underlying = PolicyDatagram::loopback_for_test().await.unwrap();
            let mut stream = open_stream_over_policy(
                &config,
                "h3-connect-policy-datagram-test",
                request,
                DialOptions::default(),
                underlying,
            )
            .await
            .unwrap();
            stream.write_all(b"through-policy").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"through-policy");
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 CONNECT policy datagram test timed out");
    }

    #[tokio::test]
    async fn injected_resolver_forwards_arguments_and_selects_first_address() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let resolver: Resolver = {
            let seen = Arc::clone(&seen);
            Arc::new(move |host, port, opts| {
                let seen = Arc::clone(&seen);
                Box::pin(async move {
                    *seen.lock().unwrap() = Some((host, port, opts.ipv6));
                    Ok(vec![
                        "127.0.0.1:443".parse().unwrap(),
                        "127.0.0.2:443".parse().unwrap(),
                    ])
                })
            })
        };
        let address = resolve_addr(
            &resolver,
            "origin.example.test",
            443,
            DialOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(address, "127.0.0.1:443".parse().unwrap());
        assert_eq!(
            seen.lock().unwrap().as_ref().unwrap(),
            &("origin.example.test".to_string(), 443, false)
        );

        let empty: Resolver = Arc::new(|_host, _port, _opts| Box::pin(async { Ok(Vec::new()) }));
        let error = resolve_addr(&empty, "empty.example.test", 8443, DialOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "no address for empty.example.test:8443");
    }

    #[tokio::test]
    async fn independent_clients_isolate_scope_caches_and_telemetry() {
        let telemetry_a: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("h3-connect", 128, 16, true)));
        let telemetry_b: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("h3-connect", 128, 16, true)));
        let resolver = test_resolver();
        let client_a = H3Client::new(telemetry_a, Arc::clone(&resolver));
        let client_b = H3Client::new(telemetry_b, resolver);
        let config = H3ConnectConfig {
            server: "127.0.0.1".into(),
            port: 443,
            username: None,
            password: None,
            sni: None,
            skip_cert_verify: true,
            server_cert_fingerprint_sha256: None,
            client_identity: None,
            server_cert_verify_name: None,
            headers: None,
            max_streams: 0,
            alpn: Vec::new(),
            port_hopping: None,
        };
        let opts = DialOptions::default();
        let key = H3SessionKey {
            scope: "owner-isolation".into(),
            config,
            ipv6: opts.ipv6,
            ip_version: opts.ip_version,
            interface: opts.interface,
            ecn: opts.ecn,
            policy_transport: false,
        };
        client_a
            .sessions
            .get_or_try_init(key.clone(), || async {
                Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                    telemetry_a,
                    Arc::clone(&client_a.resolver),
                )))
            })
            .await
            .unwrap();
        client_b
            .sessions
            .get_or_try_init(key, || async {
                Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                    telemetry_b,
                    Arc::clone(&client_b.resolver),
                )))
            })
            .await
            .unwrap();

        assert_eq!(telemetry_a.snapshot().keys, 1);
        assert_eq!(telemetry_b.snapshot().keys, 1);
        assert_eq!(telemetry_a.snapshot().sessions, 0);
        assert_eq!(telemetry_b.snapshot().sessions, 0);
        client_a.clear_session_scopes("owner-isolation");
        assert_eq!(telemetry_a.snapshot().keys, 0);
        assert_eq!(telemetry_b.snapshot().keys, 1);
        assert_eq!(telemetry_a.snapshot().sessions, 0);
        assert_eq!(telemetry_b.snapshot().sessions, 0);
    }

    #[test]
    fn connect_request_brackets_ipv6_authority() {
        let request = tcp_connect_request("[2001:db8::1]", 443, None).unwrap();
        assert_eq!(request.uri().authority().unwrap(), "[2001:db8::1]:443");
    }
}
