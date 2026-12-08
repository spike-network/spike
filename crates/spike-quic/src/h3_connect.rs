//! Shared HTTP/3 CONNECT transport and pooled QUIC/H3 sessions.
//!
//! TrustTunnel and MASQUE both need a long-lived HTTP/3 control connection
//! with independent request streams. This module owns QUIC/TLS setup, the H3
//! driver lifecycle, bounded session reuse, and a byte-stream adapter for an
//! accepted CONNECT response body.

use crate::connect_udp::{
    CapsuleDecoder, DATAGRAM_CAPSULE_TYPE, DEFAULT_CONTEXT_ID, decode_datagram_value,
    decode_http_datagram, default_connect_udp_path, encode_http_datagram,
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
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
const SEND_WINDOW: u64 = 32 * 1024 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const STREAM_DROP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STREAM_WRITE_CHUNK: usize = 64 * 1024;
const DATAGRAM_FLOW_CHANNEL_CAPACITY: usize = 64;
const SETTINGS_POLL_INTERVAL: Duration = Duration::from_millis(10);
const SETTINGS_WAIT_LIMIT: Duration = Duration::from_secs(2);
const POOLED_OPEN_TIMEOUT: Duration = Duration::from_secs(1);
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

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct UnsupportedCapability(&'static str);

fn is_non_retryable_connect_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ConnectStatusError>().is_some()
        || error.downcast_ref::<UnsupportedCapability>().is_some()
}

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
    /// TrustTunnel client random rule for the QUIC ClientHello.
    pub client_random: Option<spike_transport::ClientRandomRule>,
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
    handshake_timeout: Option<Duration>,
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
    sessions: Arc<AsyncMutex<VecDeque<Arc<H3Session>>>>,
    creation: AsyncMutex<()>,
    generation: AtomicU64,
    telemetry: &'static PoolTelemetry,
    resolver: Resolver,
}

impl H3SessionPool {
    fn new(telemetry: &'static PoolTelemetry, resolver: Resolver) -> Self {
        Self {
            sessions: Arc::new(AsyncMutex::new(VecDeque::new())),
            creation: AsyncMutex::new(()),
            generation: AtomicU64::new(0),
            telemetry,
            resolver,
        }
    }

    fn reaper(&self) -> H3SurplusReaper {
        H3SurplusReaper {
            sessions: Arc::downgrade(&self.sessions),
        }
    }
}

#[derive(Clone, Default)]
struct H3SurplusReaper {
    sessions: Weak<AsyncMutex<VecDeque<Arc<H3Session>>>>,
}

impl H3SurplusReaper {
    fn schedule_surplus_reap(&self, session: Arc<H3Session>, usage_epoch: u64) {
        if !session.try_begin_surplus_reap() {
            return;
        }
        let reaper = self.clone();
        let Ok(_runtime) = tokio::runtime::Handle::try_current() else {
            session.finish_surplus_reap();
            return;
        };
        spike_transport::tasks::spawn(async move {
            tokio::time::sleep(SURPLUS_SESSION_IDLE_TIMEOUT).await;
            session.finish_surplus_reap();
            let current_epoch = session.usage_epoch();
            if current_epoch != usage_epoch {
                if session.fully_idle() && reaper.sessions.strong_count() > 0 {
                    reaper.schedule_surplus_reap(session, current_epoch);
                }
                return;
            }
            if session.fully_idle()
                && let Some(sessions) = reaper.sessions.upgrade()
            {
                Self::retire_surplus_idle(&sessions, &session).await;
            }
        });
    }

    async fn retire_surplus_idle(
        sessions: &AsyncMutex<VecDeque<Arc<H3Session>>>,
        target: &Arc<H3Session>,
    ) {
        let mut sessions = sessions.lock().await;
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
            handshake_timeout: opts.quic_handshake_timeout,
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
            handshake_timeout: opts.quic_handshake_timeout,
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
        match H3ConnectStream::open(
            Arc::clone(&session),
            request,
            permit,
            open_timeout,
            self.reaper(),
        )
        .await
        {
            Ok(stream) => Ok(stream),
            Err(error) if is_non_retryable_connect_error(&error) => {
                if !session.alive() {
                    self.remove(&session).await;
                }
                Err(error)
            }
            Err(error) => {
                self.invalidate_transport_generation(&session).await;
                let (replacement, permit, reused) = self
                    .reserve_or_connect(config, opts, &mut datagram, None, policy_transport)
                    .await
                    .with_context(|| format!("HTTP/3 replacement after: {error:#}"))?;
                let open_timeout = session_open_timeout(opts.timeout, reused);
                let replacement_error = match H3ConnectStream::open(
                    Arc::clone(&replacement),
                    retry_request,
                    permit,
                    open_timeout,
                    self.reaper(),
                )
                .await
                {
                    Ok(stream) => return Ok(stream),
                    Err(replacement_error)
                        if is_non_retryable_connect_error(&replacement_error) =>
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
                    return match H3ConnectStream::open(
                        Arc::clone(&replacement),
                        retry_on_replacement,
                        retry_permit,
                        retry_timeout,
                        self.reaper(),
                    )
                    .await
                    {
                        Ok(stream) => Ok(stream),
                        Err(retry_error) => {
                            if !is_non_retryable_connect_error(&retry_error) {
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
                let (retry_session, retry_permit, reused) = self
                    .reserve_or_connect(config, opts, &mut no_datagram, None, false)
                    .await
                    .with_context(|| {
                        format!(
                            "HTTP/3 second replacement after: {error:#}; replacement failed: {replacement_error:#}"
                        )
                    })?;
                let retry_timeout = session_open_timeout(opts.timeout, reused);
                match H3ConnectStream::open(
                    Arc::clone(&retry_session),
                    retry_on_replacement,
                    retry_permit,
                    retry_timeout,
                    self.reaper(),
                )
                .await
                {
                    Ok(stream) => Ok(stream),
                    Err(retry_error) => {
                        if !is_non_retryable_connect_error(&retry_error) {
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
        match H3ConnectUdp::open(
            Arc::clone(&session),
            request,
            permit,
            open_timeout,
            self.reaper(),
        )
        .await
        {
            Ok(flow) => Ok(flow),
            Err(error) if is_non_retryable_connect_error(&error) => {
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
                    .await
                    .with_context(|| format!("HTTP/3 CONNECT-UDP replacement after: {error:#}"))?;
                let open_timeout = session_open_timeout(opts.timeout, reused);
                match H3ConnectUdp::open(
                    Arc::clone(&replacement),
                    retry_request,
                    permit,
                    open_timeout,
                    self.reaper(),
                )
                .await
                {
                    Ok(flow) => Ok(flow),
                    Err(replacement_error)
                        if is_non_retryable_connect_error(&replacement_error) =>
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

fn remaining_budget(
    deadline: tokio::time::Instant,
    step: &str,
    total: Duration,
) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        anyhow::bail!("{step} timed out after {total:?}");
    }
    Ok(remaining)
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
        let deadline = tokio::time::Instant::now() + opts.timeout;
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
            let resolve_budget = remaining_budget(deadline, "HTTP/3 resolve", opts.timeout)?;
            tokio::time::timeout(
                resolve_budget,
                resolve_addr(resolver, &config.server, port, opts),
            )
            .await
            .map_err(|_| anyhow::anyhow!("HTTP/3 resolve timed out after {:?}", opts.timeout))??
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
            opts.quic_handshake_timeout,
        )?);
        let connecting = endpoint
            .connect(peer, server_name)
            .with_context(|| format!("set up HTTP/3 connection to {peer}"))?;
        let handshake_budget = remaining_budget(deadline, "HTTP/3 QUIC handshake", opts.timeout)?;
        let connection = tokio::time::timeout(handshake_budget, connecting)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "HTTP/3 QUIC handshake with {server_name} at {peer} timed out after {:?}",
                    opts.timeout
                )
            })?
            .with_context(|| format!("HTTP/3 QUIC handshake with {server_name} at {peer}"))?;

        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let build_budget = remaining_budget(deadline, "initialize HTTP/3 client", opts.timeout)?;
        let (mut driver, sender) = tokio::time::timeout(
            build_budget,
            builder.build(h3_quinn::Connection::new(connection.clone())),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "initialize HTTP/3 client timed out after {:?}",
                opts.timeout
            )
        })?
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
        !self.dead.load(Ordering::SeqCst)
            && !self.retiring.load(Ordering::SeqCst)
            && self.connection.close_reason().is_none()
    }

    fn clone_sender(&self) -> H3Sender {
        self.sender.clone()
    }

    fn register_datagram_flow(
        &self,
        quarter_stream_id: u64,
        tx: mpsc::Sender<Result<Bytes, String>>,
    ) {
        self.datagram_flows
            .write()
            .expect("HTTP/3 datagram flow registry poisoned")
            .insert(quarter_stream_id, tx);
    }

    fn acquire_user(&self) -> Result<()> {
        if !self.alive() {
            anyhow::bail!("HTTP/3 session retired before request registration");
        }
        self.usage_epoch.fetch_add(1, Ordering::AcqRel);
        if self.users.fetch_add(1, Ordering::SeqCst) == 0 {
            self.telemetry.active_opened();
        }
        if !self.alive() {
            if self.release_user().is_some() {
                self.telemetry.active_closed();
            }
            anyhow::bail!("HTTP/3 session retired during request registration");
        }
        Ok(())
    }

    fn release_user_for_lease(&self) -> Option<u64> {
        let usage_epoch = self.release_user()?;
        self.telemetry.active_closed();
        Some(usage_epoch)
    }

    fn try_begin_surplus_reap(&self) -> bool {
        self.surplus_reap_scheduled
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn finish_surplus_reap(&self) {
        self.surplus_reap_scheduled.store(false, Ordering::Release);
    }

    fn usage_epoch(&self) -> u64 {
        self.usage_epoch.load(Ordering::Acquire)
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
        self.retiring.store(true, Ordering::SeqCst);
        self.dead.store(true, Ordering::SeqCst);
        self.connection
            .close(quinn::VarInt::from_u32(0x10c), reason.as_bytes());
    }

    fn retire_when_idle(&self) {
        self.retiring.store(true, Ordering::SeqCst);
        if self.users.load(Ordering::SeqCst) == 0 {
            self.connection.close(
                quinn::VarInt::from_u32(0x10c),
                b"pooled HTTP/3 session invalidated",
            );
        }
    }

    fn release_user(&self) -> Option<u64> {
        let previous = self.users.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "HTTP/3 session user count underflow");
        if previous == 1
            && (self.retiring.load(Ordering::SeqCst) || self.dead.load(Ordering::SeqCst))
        {
            self.connection.close(
                quinn::VarInt::from_u32(0x10c),
                b"retired HTTP/3 session became idle",
            );
        }
        (previous == 1).then(|| self.usage_epoch.fetch_add(1, Ordering::AcqRel) + 1)
    }

    fn fully_idle(&self) -> bool {
        self.users.load(Ordering::SeqCst) == 0
            && self.streams.available_permits() == self.stream_capacity
    }

    async fn wait_for_extended_connect_support(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let wait_deadline = deadline.min(tokio::time::Instant::now() + SETTINGS_WAIT_LIMIT);
        loop {
            if let std::borrow::Cow::Borrowed(settings) = self.sender.settings() {
                if settings.enable_extended_connect() {
                    return Ok(());
                }
                return Err(UnsupportedCapability(
                    "MASQUE server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL",
                )
                .into());
            }
            if !self.alive() {
                anyhow::bail!("HTTP/3 connection closed before receiving server SETTINGS");
            }
            let remaining = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!("timed out waiting for HTTP/3 server SETTINGS before CONNECT-UDP");
            }
            tokio::time::sleep(SETTINGS_POLL_INTERVAL.min(remaining)).await;
        }
    }

    async fn wait_for_datagram_support(&self, deadline: tokio::time::Instant) -> Result<()> {
        let wait_deadline = deadline.min(tokio::time::Instant::now() + SETTINGS_WAIT_LIMIT);
        loop {
            if let std::borrow::Cow::Borrowed(settings) = self.sender.settings() {
                if settings.enable_datagram() {
                    return Ok(());
                }
                return Err(UnsupportedCapability(
                    "MASQUE server does not advertise H3_DATAGRAM support",
                )
                .into());
            }
            if !self.alive() {
                anyhow::bail!("HTTP/3 connection closed before advertising H3_DATAGRAM");
            }
            let remaining = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!("MASQUE server did not advertise H3_DATAGRAM support");
            }
            tokio::time::sleep(SETTINGS_POLL_INTERVAL.min(remaining)).await;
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
    async fn open(
        session: Arc<H3Session>,
        mut request: Request<()>,
        permit: OwnedSemaphorePermit,
        timeout: Duration,
        reaper: H3SurplusReaper,
    ) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        session.apply_request_headers(&mut request)?;
        let lease = H3SessionLease::acquire(Arc::clone(&session), reaper)?;
        // RFC 9220 Section 3: wait for the server SETTINGS frame before
        // sending an Extended CONNECT request.
        session.wait_for_extended_connect_support(deadline).await?;
        let mut sender = session.clone_sender();
        let send_budget = remaining_budget(deadline, "HTTP/3 CONNECT-UDP request", timeout)?;
        let mut request_stream =
            match tokio::time::timeout(send_budget, sender.send_request(request)).await {
                Ok(result) => result.context("send HTTP/3 CONNECT-UDP request")?,
                Err(_) => {
                    anyhow::bail!("HTTP/3 CONNECT-UDP request timed out after {timeout:?}");
                }
            };
        let quarter_stream_id = request_stream.id().index();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_FLOW_CHANNEL_CAPACITY);
        session.register_datagram_flow(quarter_stream_id, datagram_tx.clone());

        let recv_budget = match remaining_budget(deadline, "HTTP/3 CONNECT-UDP response", timeout) {
            Ok(budget) => budget,
            Err(error) => {
                session.remove_datagram_flow(quarter_stream_id);
                return Err(error);
            }
        };
        let response = match tokio::time::timeout(recv_budget, request_stream.recv_response()).await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                session.remove_datagram_flow(quarter_stream_id);
                return Err(error).context("receive HTTP/3 CONNECT-UDP response");
            }
            Err(_) => {
                session.remove_datagram_flow(quarter_stream_id);
                anyhow::bail!("HTTP/3 CONNECT-UDP response timed out after {timeout:?}");
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            session.retire("proxy authentication rejected");
        }
        if !response.status().is_success() {
            session.remove_datagram_flow(quarter_stream_id);
            return Err(ConnectStatusError(response.status()).into());
        }
        if let Err(error) = session.wait_for_datagram_support(deadline).await {
            session.remove_datagram_flow(quarter_stream_id);
            return Err(error);
        }
        session.activate_port_hopping();
        let control_task = spike_transport::tasks::spawn(async move {
            let mut decoder = CapsuleDecoder::default();
            loop {
                match request_stream.recv_data().await {
                    Ok(Some(mut data)) => {
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            let length = chunk.len();
                            if let Err(error) = decoder.push(chunk) {
                                let _ = datagram_tx.send(Err(error.to_string())).await;
                                return;
                            }
                            data.advance(length);
                            loop {
                                match decoder.next() {
                                    Ok(Some(capsule)) => {
                                        if capsule.capsule_type != DATAGRAM_CAPSULE_TYPE {
                                            continue;
                                        }
                                        let (context_id, payload) =
                                            match decode_datagram_value(&capsule.value) {
                                                Ok(decoded) => decoded,
                                                Err(error) => {
                                                    let _ = datagram_tx
                                                        .send(Err(error.to_string()))
                                                        .await;
                                                    return;
                                                }
                                            };
                                        if context_id != DEFAULT_CONTEXT_ID {
                                            debug!(
                                                context_id,
                                                "discarding unregistered CONNECT-UDP capsule context"
                                            );
                                            continue;
                                        }
                                        match datagram_tx
                                            .try_send(Ok(Bytes::copy_from_slice(payload)))
                                        {
                                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(error) => {
                                        let _ = datagram_tx.send(Err(error.to_string())).await;
                                        return;
                                    }
                                }
                            }
                        }
                    }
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
        Ok(Self {
            guard: Arc::new(H3DatagramFlow {
                quarter_stream_id,
                session: lease,
                _permit: permit,
                control_task,
            }),
            receiver: datagram_rx,
        })
    }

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
    handshake_timeout: Option<Duration>,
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
    let mut tls = (*tls).clone();
    if let Some(rule) = &config.client_random {
        tls.client_random_hook = Some(rule.hook());
    }
    let quic_tls = QuicClientConfig::try_from(tls)
        .map_err(|error| anyhow::anyhow!("HTTP/3 TLS config: {error}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    client.transport_config(Arc::new(make_transport_config(
        policy_transport,
        handshake_timeout,
    )));
    Ok(client)
}

fn make_transport_config(
    policy_transport: bool,
    handshake_timeout: Option<Duration>,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    crate::session::apply_liveness(&mut transport, handshake_timeout);
    transport
        .stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .receive_window(quinn::VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
        .max_concurrent_bidi_streams(0u32.into());
    if policy_transport {
        transport
            .initial_mtu(POLICY_QUIC_MTU)
            .min_mtu(POLICY_QUIC_MTU)
            .mtu_discovery_config(None);
    }
    transport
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
    writer: Option<PollSender<WriteMessage>>,
    drop_notify: Option<oneshot::Sender<()>>,
    reader: mpsc::Receiver<Result<Bytes, String>>,
    read_buffer: Bytes,
    read_task: tokio::task::JoinHandle<()>,
    flush_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_complete: bool,
    _permit: OwnedSemaphorePermit,
    _session: H3SessionLease,
}

fn poll_drop_deadline(
    drain_deadline: &mut Option<tokio::time::Instant>,
    dropped_rx: &mut Option<oneshot::Receiver<()>>,
    drop_drain_timeout: Duration,
) {
    if drain_deadline.is_some() {
        return;
    }
    if let Some(rx) = dropped_rx.as_mut()
        && !matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty))
    {
        *dropped_rx = None;
        *drain_deadline = Some(tokio::time::Instant::now() + drop_drain_timeout);
    }
}

async fn await_with_drop_deadline<F, T>(
    fut: F,
    drain_deadline: &mut Option<tokio::time::Instant>,
    dropped_rx: &mut Option<oneshot::Receiver<()>>,
    drop_drain_timeout: Duration,
) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::pin!(fut);
    if let Some(deadline) = *drain_deadline {
        return tokio::time::timeout_at(deadline, fut).await.ok();
    }
    if let Some(rx) = dropped_rx.as_mut() {
        tokio::select! {
            biased;
            output = &mut fut => return Some(output),
            _ = rx => {
                *dropped_rx = None;
                *drain_deadline = Some(tokio::time::Instant::now() + drop_drain_timeout);
            }
        }
        let deadline = drain_deadline.expect("drain deadline set when stream dropped");
        return tokio::time::timeout_at(deadline, fut).await.ok();
    }
    Some(fut.await)
}

async fn run_write_task(
    mut send: H3SendStream,
    mut write_rx: mpsc::Receiver<WriteMessage>,
    mut dropped_rx: Option<oneshot::Receiver<()>>,
    drop_drain_timeout: Duration,
) {
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    loop {
        let message = write_rx.recv().await;
        poll_drop_deadline(&mut drain_deadline, &mut dropped_rx, drop_drain_timeout);
        match message {
            Some(WriteMessage::Data(data)) => {
                let sent = await_with_drop_deadline(
                    send.send_data(data),
                    &mut drain_deadline,
                    &mut dropped_rx,
                    drop_drain_timeout,
                )
                .await
                .is_some_and(|result| result.is_ok());
                if !sent {
                    return;
                }
            }
            Some(WriteMessage::Flush(acknowledge)) => {
                let _ = acknowledge.send(Ok(()));
            }
            Some(WriteMessage::Finish(acknowledge)) => {
                let Some(result) = await_with_drop_deadline(
                    send.finish(),
                    &mut drain_deadline,
                    &mut dropped_rx,
                    drop_drain_timeout,
                )
                .await
                else {
                    return;
                };
                let _ = acknowledge.send(result.map_err(|error| error.to_string()));
                return;
            }
            None => {
                if drain_deadline.is_none() {
                    dropped_rx = None;
                    drain_deadline = Some(tokio::time::Instant::now() + drop_drain_timeout);
                }
                let _ = await_with_drop_deadline(
                    send.finish(),
                    &mut drain_deadline,
                    &mut dropped_rx,
                    drop_drain_timeout,
                )
                .await;
                return;
            }
        }
    }
}

impl H3ConnectStream {
    async fn open(
        session: Arc<H3Session>,
        mut request: Request<()>,
        permit: OwnedSemaphorePermit,
        timeout: Duration,
        reaper: H3SurplusReaper,
    ) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        session.apply_request_headers(&mut request)?;
        let lease = H3SessionLease::acquire(Arc::clone(&session), reaper)?;
        let mut sender = session.clone_sender();
        let send_budget = remaining_budget(deadline, "HTTP/3 CONNECT request", timeout)?;
        let mut request_stream =
            match tokio::time::timeout(send_budget, sender.send_request(request)).await {
                Ok(result) => result.context("send HTTP/3 CONNECT request")?,
                Err(_) => {
                    anyhow::bail!("HTTP/3 CONNECT request timed out after {timeout:?}");
                }
            };
        let recv_budget = remaining_budget(deadline, "HTTP/3 CONNECT response", timeout)?;
        let response = match tokio::time::timeout(recv_budget, request_stream.recv_response()).await
        {
            Ok(result) => result.context("receive HTTP/3 CONNECT response")?,
            Err(_) => {
                anyhow::bail!("HTTP/3 CONNECT response timed out after {timeout:?}");
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            session.retire("proxy authentication rejected");
        }
        if !response.status().is_success() {
            return Err(ConnectStatusError(response.status()).into());
        }
        session.activate_port_hopping();
        Ok(Self::new(request_stream, permit, lease))
    }

    fn new(stream: H3RequestStream, permit: OwnedSemaphorePermit, session: H3SessionLease) -> Self {
        Self::new_with_drop_timeout(stream, permit, session, STREAM_DROP_DRAIN_TIMEOUT).0
    }

    fn new_with_drop_timeout(
        stream: H3RequestStream,
        permit: OwnedSemaphorePermit,
        session: H3SessionLease,
        drop_drain_timeout: Duration,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (send, mut recv): (H3SendStream, H3RecvStream) = stream.split();
        let (write_tx, write_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (drop_notify, dropped_rx) = oneshot::channel();
        let write_task = spike_transport::tasks::spawn(run_write_task(
            send,
            write_rx,
            Some(dropped_rx),
            drop_drain_timeout,
        ));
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
        (
            Self {
                writer: Some(PollSender::new(write_tx)),
                drop_notify: Some(drop_notify),
                reader: read_rx,
                read_buffer: Bytes::new(),
                read_task,
                flush_ack: None,
                shutdown_ack: None,
                shutdown_complete: false,
                _permit: permit,
                _session: session,
            },
            write_task,
        )
    }
}

struct H3SessionLease {
    session: Arc<H3Session>,
    reaper: H3SurplusReaper,
}

impl H3SessionLease {
    fn acquire(session: Arc<H3Session>, reaper: H3SurplusReaper) -> Result<Self> {
        session.acquire_user()?;
        Ok(Self { session, reaper })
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
        let Some(usage_epoch) = self.session.release_user_for_lease() else {
            return;
        };
        self.reaper
            .schedule_surplus_reap(Arc::clone(&self.session), usage_epoch);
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
        // Closing the write channel lets the writer task drain already-accepted
        // DATA frames and finish cleanly instead of truncating buffered writes,
        // while drop_notify arms the drain timeout even if send_data is already
        // waiting on HTTP/3 flow control.
        self.writer.take();
        self.drop_notify.take();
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
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            )));
        };
        poll_buffered_write(writer, cx, buffer)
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
            let Some(writer) = self.writer.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/3 CONNECT writer stopped",
                )));
            };
            match writer.poll_reserve(cx) {
                Poll::Ready(Ok(())) => {
                    let (send, receive) = oneshot::channel();
                    if writer.send_item(WriteMessage::Flush(send)).is_err() {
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
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            )));
        };
        match writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let (send, receive) = oneshot::channel();
                if writer.send_item(WriteMessage::Finish(send)).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    )));
                }
                self.shutdown_ack = Some(receive);
                self.writer.take();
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
mod tests;
