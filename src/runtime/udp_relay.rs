//! SOCKS5 UDP ASSOCIATE inbound + multiplexed UDP outbound sessions.
//!
//! One TCP control channel owns a UDP socket. Client datagrams are demuxed by
//! `(client_addr, policy)` into long-lived outbound sessions that carry many
//! packets (and many destinations) until the control channel closes or idle.
//!
//! Outbounds: DIRECT, SS AEAD-2017 / SS2022, SOCKS5 / SOCKS5-TLS, Trojan
//! (+ optional WS), Hysteria2, TUIC, VMess, AnyTLS UoT v2, and HTTP/2
//! CONNECT-UDP capsules, and MASQUE CONNECT-UDP over HTTP/3 Datagrams.

use crate::runtime::capture::tproxy::TproxyUdpReplySocket;
use crate::runtime::dns::{DnsCacheToken, DnsResolver};
use crate::runtime::group::{PolicyEngine, UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{InboundCtx, base_meta, group_for_policy, proxy_target_host};
use crate::runtime::outbound::hysteria2::{Hy2Config, Hy2UdpLease};
use crate::runtime::outbound::shadow_tls::ShadowTlsConfig;
use crate::runtime::outbound::ss::{
    Ss2022UdpSession, SsAead2017Udp, SsMethod, SsStreamUdp, encode_addr, parse_addr,
};
use crate::runtime::outbound::tuic::{TuicConfig, TuicUdpLease};
use crate::runtime::outbound::{DialOptions, Outbound};
use crate::runtime::policy::LeafPolicy;
use crate::runtime::router::classify_udp_protocol;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{Instrument, debug, info, warn};

const MAX_SESSIONS_PER_ASSOCIATE: usize = 256;
const MAX_ROUTE_CACHE_ENTRIES: usize = 512;
// Short TTL keeps rule matching off the hot path while still refreshing
// time-dependent routing inputs. Group state uses an explicit generation.
pub(crate) const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(5);
const DIRECT_ADDRESS_CACHE_POSITIVE_TTL: Duration = Duration::from_secs(60);
const DIRECT_ADDRESS_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const MAX_DIRECT_ADDRESS_CACHE_ENTRIES: usize = 512;
const MAX_DIRECT_ADDRESSES_PER_DESTINATION: usize = 32;
const MAX_SNELL_QPM_FLOWS_PER_SESSION: usize = 256;
const MAX_VMESS_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const UDP_SESSION_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    client: SocketAddr,
    transport: Arc<UdpTransportIdentity>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct UdpTransportIdentity {
    policy_key: String,
    leaf_name: String,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
}

/// Cached rule match and concrete leaf for one `(dest_host, dest_port)`.
#[derive(Clone)]
struct CachedUdpRoute {
    policy: String,
    policy_key: String,
    rule: String,
    group: String,
    leaf_name: String,
    leaf: LeafPolicy,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
    proxy_target: Option<IpAddr>,
    group_choices: Vec<UdpGroupChoice>,
    dns: crate::runtime::ControlConnectionDnsDecision,
    pre_matching: bool,
    root_generation: u64,
    leaf_generation: u64,
    protocol: &'static str,
    resolved_at: Instant,
    transport_identity: Arc<UdpTransportIdentity>,
}

struct CachedDirectAddresses {
    addresses: Arc<[SocketAddr]>,
    resolved_at: Instant,
    resolver_token: Option<DnsCacheToken>,
}

impl CachedDirectAddresses {
    fn is_fresh(&self, now: Instant) -> bool {
        let ttl = if self.addresses.is_empty() {
            DIRECT_ADDRESS_CACHE_NEGATIVE_TTL
        } else {
            DIRECT_ADDRESS_CACHE_POSITIVE_TTL
        };
        now.saturating_duration_since(self.resolved_at) < ttl
    }
}

enum DirectHostAddresses {
    One {
        port: u16,
        cached: CachedDirectAddresses,
    },
    Many(Vec<(u16, CachedDirectAddresses)>),
}

impl DirectHostAddresses {
    fn get(&self, port: u16) -> Option<&CachedDirectAddresses> {
        match self {
            Self::One {
                port: cached_port,
                cached,
            } => (*cached_port == port).then_some(cached),
            Self::Many(entries) => entries
                .iter()
                .find_map(|(cached_port, cached)| (*cached_port == port).then_some(cached)),
        }
    }

    fn contains(&self, port: u16) -> bool {
        self.get(port).is_some()
    }

    /// Inserts one port and reports whether the host gained a new entry.
    fn insert(&mut self, port: u16, cached: CachedDirectAddresses) -> bool {
        match self {
            Self::One {
                port: cached_port,
                cached: existing,
            } if *cached_port == port => {
                *existing = cached;
                false
            }
            Self::One { .. } => {
                let previous = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::One {
                    port: previous_port,
                    cached: previous_cached,
                } = previous
                else {
                    unreachable!("matched direct host entry changed variant")
                };
                *self = Self::Many(vec![(previous_port, previous_cached), (port, cached)]);
                true
            }
            Self::Many(entries) => {
                if let Some((_, existing)) = entries
                    .iter_mut()
                    .find(|(cached_port, _)| *cached_port == port)
                {
                    *existing = cached;
                    false
                } else {
                    entries.push((port, cached));
                    true
                }
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::One { .. } => 1,
            Self::Many(entries) => entries.len(),
        }
    }

    fn retain_fresh(&mut self, now: Instant) -> bool {
        match self {
            Self::One { cached, .. } => cached.is_fresh(now),
            Self::Many(entries) => {
                entries.retain(|(_, cached)| cached.is_fresh(now));
                match entries.len() {
                    0 => false,
                    1 => {
                        let (port, cached) = entries.pop().expect("one direct host entry remains");
                        *self = Self::One { port, cached };
                        true
                    }
                    _ => true,
                }
            }
        }
    }

    fn remove(&mut self, port: u16) -> Option<CachedDirectAddresses> {
        match self {
            Self::One {
                port: cached_port, ..
            } if *cached_port == port => {
                let previous = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::One { cached, .. } = previous else {
                    unreachable!("matched direct host entry changed variant")
                };
                Some(cached)
            }
            Self::One { .. } => None,
            Self::Many(entries) => {
                let index = entries
                    .iter()
                    .position(|(cached_port, _)| *cached_port == port)?;
                let (_, cached) = entries.swap_remove(index);
                if entries.len() == 1 {
                    let (remaining_port, remaining_cached) =
                        entries.pop().expect("one direct host entry remains");
                    *self = Self::One {
                        port: remaining_port,
                        cached: remaining_cached,
                    };
                }
                Some(cached)
            }
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Many(entries) if entries.is_empty())
    }

    fn oldest(&self) -> (u16, Instant) {
        match self {
            Self::One { port, cached } => (*port, cached.resolved_at),
            Self::Many(entries) => entries
                .iter()
                .min_by_key(|(_, cached)| cached.resolved_at)
                .map(|(port, cached)| (*port, cached.resolved_at))
                .expect("multi-port direct host cache cannot be empty"),
        }
    }
}

#[derive(Default)]
struct DirectAddressCache {
    entries: HashMap<String, DirectHostAddresses>,
    entry_count: usize,
}

impl DirectAddressCache {
    async fn resolve(
        &mut self,
        resolver: Option<&DnsResolver>,
        host: &str,
        port: u16,
        opts: DialOptions,
    ) -> Result<Arc<[SocketAddr]>> {
        let normalized_host = normalize_destination_host(host);
        let resolver_token = resolver.map(DnsResolver::cache_token);
        if let Some(addresses) = self.get(
            normalized_host.as_ref(),
            port,
            Instant::now(),
            resolver_token,
        ) {
            return Ok(addresses);
        }

        let addresses = tokio::time::timeout(opts.timeout, async {
            if let Some(binding) = opts.interface.filter(|binding| binding.dns_follow()) {
                Ok(crate::runtime::dns::resolve_system_on_interface(
                    host,
                    opts.ipv6_enabled(),
                    binding,
                )
                .await?
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect::<Vec<_>>())
            } else if let Some(resolver) = resolver {
                Ok(resolver
                    .resolve(host)
                    .await
                    .into_iter()
                    .filter(|address| opts.ip_version.allows(*address, opts.ipv6))
                    .map(|address| SocketAddr::new(address, port))
                    .collect::<Vec<_>>())
            } else {
                crate::runtime::outbound::resolve_addresses(host, port, opts).await
            }
        })
        .await
        .with_context(|| format!("resolve UDP destination {host}:{port} timed out"))??;
        let mut unique = HashSet::with_capacity(MAX_DIRECT_ADDRESSES_PER_DESTINATION);
        let addresses: Arc<[SocketAddr]> = addresses
            .into_iter()
            .filter(|address| unique.insert(*address))
            .take(MAX_DIRECT_ADDRESSES_PER_DESTINATION)
            .collect::<Vec<_>>()
            .into();
        if resolver_token.is_none() || addresses.is_empty() {
            self.insert(
                normalized_host,
                port,
                Arc::clone(&addresses),
                Instant::now(),
                resolver_token,
            );
        } else {
            // DnsResolver already owns the authoritative positive cache. A
            // second 60-second layer here would survive `/dns/flush` and can
            // extend a nearly-expired resolver entry past its own lifetime.
            self.remove(normalized_host.as_ref(), port);
        }
        Ok(addresses)
    }

    fn get(
        &self,
        host: &str,
        port: u16,
        now: Instant,
        resolver_token: Option<DnsCacheToken>,
    ) -> Option<Arc<[SocketAddr]>> {
        self.entries.get(host)?.get(port).and_then(|cached| {
            let source_matches = cached.resolver_token == resolver_token;
            let configured_entry_is_negative =
                resolver_token.is_none() || cached.addresses.is_empty();
            (source_matches && configured_entry_is_negative && cached.is_fresh(now))
                .then(|| Arc::clone(&cached.addresses))
        })
    }

    fn insert(
        &mut self,
        host: Cow<'_, str>,
        port: u16,
        addresses: Arc<[SocketAddr]>,
        now: Instant,
        resolver_token: Option<DnsCacheToken>,
    ) {
        if self.entry_count >= MAX_DIRECT_ADDRESS_CACHE_ENTRIES {
            self.retain_fresh(now);
            let replacing = self
                .entries
                .get(host.as_ref())
                .is_some_and(|ports| ports.contains(port));
            if self.entry_count >= MAX_DIRECT_ADDRESS_CACHE_ENTRIES && !replacing {
                self.evict_oldest();
            }
        }

        let cached = CachedDirectAddresses {
            addresses,
            resolved_at: now,
            resolver_token,
        };
        if let Some(ports) = self.entries.get_mut(host.as_ref()) {
            if ports.insert(port, cached) {
                self.entry_count += 1;
            }
        } else {
            self.entries
                .insert(host.into_owned(), DirectHostAddresses::One { port, cached });
            self.entry_count += 1;
        }
    }

    fn remove(&mut self, host: &str, port: u16) -> Option<CachedDirectAddresses> {
        let mut remove_host = false;
        let removed = self.entries.get_mut(host).and_then(|ports| {
            let removed = ports.remove(port);
            remove_host = ports.is_empty();
            removed
        });
        if remove_host {
            self.entries.remove(host);
        }
        if removed.is_some() {
            self.entry_count -= 1;
        }
        removed
    }

    fn retain_fresh(&mut self, now: Instant) {
        let mut entry_count = 0;
        self.entries.retain(|_, ports| {
            let keep = ports.retain_fresh(now);
            if keep {
                entry_count += ports.len();
            }
            keep
        });
        self.entry_count = entry_count;
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .entries
            .iter()
            .map(|(host, ports)| {
                let (port, resolved_at) = ports.oldest();
                (host, port, resolved_at)
            })
            .min_by_key(|(_, _, resolved_at)| *resolved_at)
            .map(|(host, port, _)| (host.clone(), port));
        if let Some((host, port)) = oldest {
            self.remove(&host, port);
        }
    }
}

fn normalize_destination_host(host: &str) -> Cow<'_, str> {
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

pub(crate) type UdpSessionPacket = (String, u16, Vec<u8>);

type PolicyDatagramFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PolicyDatagram>> + Send + 'a>>;

pub(crate) struct UdpSessionHandle {
    tx: Option<mpsc::Sender<UdpSessionPacket>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    suppress_smart_failure: Arc<AtomicBool>,
    tracking: Option<UdpSessionTracking>,
}

struct UdpSessionTracking {
    conn_log: Arc<ConnectionLog>,
    id: u64,
    outcome: Arc<Mutex<Option<UdpSessionOutcome>>>,
}

#[derive(Clone)]
struct UdpSessionOutcome {
    ok: bool,
    error: Option<String>,
}

struct ReapingUdpSession {
    task: JoinHandle<()>,
    tracking: Option<UdpSessionTracking>,
    intentional: bool,
}

impl UdpSessionHandle {
    pub(crate) fn is_closed(&self) -> bool {
        self.tx.as_ref().is_none_or(mpsc::Sender::is_closed)
    }

    pub(crate) fn try_send(&self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        self.tx
            .as_ref()
            .context("udp session is closed")?
            .try_send((host, port, payload))
            .map_err(|_| anyhow::anyhow!("udp session channel full or closed"))
    }

    pub(crate) async fn shutdown(mut self) {
        let Some(reaping) = self.take_reaping(true, false) else {
            return;
        };
        // The owned reaper survives cancellation of the caller. Otherwise a
        // cancelled manager shutdown could detach the task and lose tracking.
        let reaper = reaping.spawn_reaper();
        let _ = reaper.await;
    }

    /// Retire a superseded route immediately without creating a detached
    /// reaper task. This is used by SOCKS route churn, where repeated pinning
    /// could otherwise accumulate shutdown futures behind a stuck send.
    #[cfg(test)]
    async fn abort(self) {
        let _ = self.begin_abort().spawn_reaper().await;
    }

    fn begin_abort(mut self) -> ReapingUdpSession {
        self.take_reaping(true, true)
            .expect("live UDP session handle must own its task")
    }

    fn begin_reap(mut self) -> ReapingUdpSession {
        self.take_reaping(false, false)
            .expect("closed UDP session handle must own its task")
    }

    fn take_reaping(
        &mut self,
        intentional: bool,
        abort_immediately: bool,
    ) -> Option<ReapingUdpSession> {
        if intentional {
            self.suppress_smart_failure.store(true, Ordering::Release);
        }
        drop(self.tx.take());
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let task = self.task.take()?;
        if abort_immediately {
            task.abort();
        }
        Some(ReapingUdpSession {
            task,
            tracking: self.tracking.take(),
            intentional,
        })
    }
}

impl Drop for UdpSessionHandle {
    fn drop(&mut self) {
        let Some(reaping) = self.take_reaping(true, true) else {
            return;
        };
        // Dropping a HashMap, an unpolled shutdown future, or a cancelled
        // packet handler must not detach the transport or leak its live
        // ConnectionLog entry. The reaper is strictly bounded.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(reaping.finish());
        }
    }
}

impl ReapingUdpSession {
    async fn finish(mut self) {
        let task_result =
            match tokio::time::timeout(UDP_SESSION_SHUTDOWN_GRACE, &mut self.task).await {
                Ok(result) => Some(result),
                Err(_) => {
                    self.task.abort();
                    tokio::time::timeout(UDP_SESSION_SHUTDOWN_GRACE, &mut self.task)
                        .await
                        .ok()
                }
            };
        finish_udp_session_tracking(self.tracking, self.intentional, task_result).await;
    }

    fn spawn_reaper(self) -> JoinHandle<()> {
        tokio::spawn(self.finish())
    }
}

async fn finish_udp_session_tracking(
    tracking: Option<UdpSessionTracking>,
    intentional: bool,
    task_result: Option<Result<(), tokio::task::JoinError>>,
) {
    if let Some(tracking) = tracking {
        // The session task normally finishes its own record. `finish` is
        // idempotent, so this also closes the live entry if cancellation
        // aborted the task before it reached its epilogue.
        let outcome = tracking
            .outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let (ok, error) = if let Some(outcome) = outcome {
            (outcome.ok, outcome.error)
        } else if let Some(Err(error)) = task_result.as_ref()
            && error.is_panic()
        {
            (false, Some(format!("UDP session task panicked: {error}")))
        } else if intentional {
            (true, None)
        } else {
            let detail = match task_result {
                Some(Err(error)) => format!(": {error}"),
                Some(Ok(())) => " without reporting an outcome".to_string(),
                None => " and did not stop before the cleanup deadline".to_string(),
            };
            (
                false,
                Some(format!("UDP session task stopped unexpectedly{detail}")),
            )
        };
        tracking.conn_log.finish(tracking.id, ok, error).await;
    }
}

/// Bidirectional datagram session provided by one resolved policy leaf.
///
/// Each packet retains its destination/source address and message boundary, so
/// another UDP-capable outbound can use this session as its transport.
pub(crate) struct PolicyDatagram {
    tx: mpsc::Sender<UdpSessionPacket>,
    rx: mpsc::Receiver<UdpSessionPacket>,
    done: oneshot::Receiver<Result<()>>,
    task: JoinHandle<()>,
    smart_observer: Option<SmartDatagramObserver>,
}

struct SmartDatagramObserver {
    engine: Weak<PolicyEngine>,
    group: String,
    member: String,
    target_host: String,
    first_sent_at: Option<Instant>,
    feedback_reported: bool,
    suppress_failure: Arc<AtomicBool>,
}

struct SmartDatagramContext {
    group: String,
    target_host: String,
}

#[derive(Clone, Default)]
struct DatagramResolvers {
    target: Option<Arc<DnsResolver>>,
    probe: Option<Arc<DnsResolver>>,
    suppress_smart_failure: Arc<AtomicBool>,
}

struct OpenDatagramContext {
    smart: Option<SmartDatagramContext>,
    resolvers: DatagramResolvers,
}

enum PreparedUnderlying {
    None,
    Datagram(PolicyDatagram),
    Stream(StreamUnderlying),
    Socks5 {
        control: AnyStream,
        datagram: PolicyDatagram,
    },
}

#[derive(Clone)]
struct StreamUnderlying {
    engine: Arc<PolicyEngine>,
    policy: String,
    server: String,
    port: u16,
    chain: Vec<String>,
    probe_resolver: Option<Arc<DnsResolver>>,
    reuse_scope: String,
    datagram: Option<DatagramUnderlying>,
}

impl StreamUnderlying {
    async fn dial(&self) -> Result<AnyStream> {
        self.engine
            .dial_chained(
                &self.policy,
                &self.server,
                self.port,
                self.chain.clone(),
                self.probe_resolver.clone(),
            )
            .await
            .with_context(|| {
                format!(
                    "stream underlying-proxy `{}` to {}:{}",
                    self.policy, self.server, self.port
                )
            })
    }
}

async fn dial_shadowable_stream(
    underlying: Option<&StreamUnderlying>,
    server: &str,
    port: u16,
    shadow_tls: Option<&ShadowTlsConfig>,
    opts: DialOptions,
) -> Result<AnyStream> {
    let stream = match underlying {
        Some(underlying) => underlying.dial().await?,
        None => AnyStream::new(
            crate::runtime::outbound::tcp_connect(server, port, opts)
                .await
                .with_context(|| format!("connect stream proxy {server}:{port}"))?,
        ),
    };
    match shadow_tls {
        Some(config) => {
            crate::runtime::outbound::shadow_tls::wrap(stream, server, config, opts.timeout)
                .await
                .with_context(|| {
                    format!(
                        "ShadowTLS v{} UDP transport to {server}:{port}",
                        config.version().as_u8()
                    )
                })
        }
        None => Ok(stream),
    }
}

#[derive(Clone)]
struct DatagramUnderlying {
    engine: Arc<PolicyEngine>,
    policy: String,
    server: String,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    resolvers: DatagramResolvers,
}

impl DatagramUnderlying {
    async fn udp_capable(&self) -> Result<bool> {
        let resolved = self
            .engine
            .resolve_udp_leaf_with_resolver(
                &self.policy,
                &self.server,
                self.resolvers.probe.clone(),
            )
            .await?;
        Ok(resolved.leaf.outbound.udp_capable())
    }

    async fn dial(&self) -> Result<PolicyDatagram> {
        open_policy_datagram_inner(
            &self.engine,
            &self.policy,
            &self.server,
            self.chain.clone(),
            self.idle_timeout,
            self.dial_options,
            self.resolvers.clone(),
        )
        .await
        .with_context(|| {
            format!(
                "datagram underlying-proxy `{}` to {}",
                self.policy, self.server
            )
        })
    }
}

impl PolicyDatagram {
    #[cfg(test)]
    pub(crate) async fn loopback_for_test() -> Result<Self> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let (tx, mut requests) = mpsc::channel::<UdpSessionPacket>(64);
        let (replies, rx) = mpsc::channel::<UdpSessionPacket>(64);
        let (done_tx, done) = oneshot::channel();
        let task = tokio::spawn(async move {
            let result = async {
                let mut buffer = vec![0_u8; 65_535];
                loop {
                    tokio::select! {
                        request = requests.recv() => {
                            let Some((_host, port, payload)) = request else {
                                return Ok(());
                            };
                            socket
                                .send_to(&payload, (std::net::Ipv4Addr::LOCALHOST, port))
                                .await?;
                        }
                        received = socket.recv_from(&mut buffer) => {
                            let (length, peer) = received?;
                            replies
                                .send((peer.ip().to_string(), peer.port(), buffer[..length].to_vec()))
                                .await
                                .map_err(|_| anyhow::anyhow!("test policy datagram receiver closed"))?;
                        }
                    }
                }
            }
            .await;
            let _ = done_tx.send(result);
        });
        Ok(Self {
            tx,
            rx,
            done,
            task,
            smart_observer: None,
        })
    }

    pub(crate) async fn send(&mut self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        if let Some(observer) = self.smart_observer.as_mut()
            && observer.first_sent_at.is_none()
        {
            observer.first_sent_at = Some(Instant::now());
        }
        let result = self
            .tx
            .send((host, port, payload))
            .await
            .map_err(|_| anyhow::anyhow!("policy datagram transport closed"));
        if result.is_err() {
            self.report_smart_failure().await;
        }
        result
    }

    pub(crate) async fn recv(&mut self) -> Result<UdpSessionPacket> {
        loop {
            let silent_remaining = self.smart_observer.as_ref().and_then(|observer| {
                (!observer.feedback_reported)
                    .then_some(observer.first_sent_at)
                    .flatten()
                    .map(|sent_at| {
                        super::group::SMART_SILENT_RESPONSE_TIMEOUT
                            .saturating_sub(sent_at.elapsed())
                    })
            });
            let packet = if let Some(remaining) = silent_remaining {
                tokio::select! {
                    packet = self.rx.recv() => packet,
                    () = tokio::time::sleep(remaining) => {
                        self.report_smart_failure().await;
                        continue;
                    }
                }
            } else {
                self.rx.recv().await
            };
            if let Some(packet) = packet {
                self.report_smart_success().await;
                return Ok(packet);
            }
            break;
        }
        match (&mut self.done).await {
            // Every policy layer owns the same idle timeout. A clean inner
            // timeout must remain quiescent until the caller's timeout wins;
            // translating it into an error makes nested sessions race and
            // records successful UDP flows as failed.
            Ok(Ok(())) => std::future::pending().await,
            Ok(Err(error)) => {
                self.report_smart_failure().await;
                Err(error)
            }
            Err(_) => {
                self.report_smart_failure().await;
                bail!("policy datagram transport task stopped unexpectedly")
            }
        }
    }

    async fn report_smart_success(&mut self) {
        let Some(observer) = self.smart_observer.as_mut() else {
            return;
        };
        if observer.feedback_reported {
            return;
        }
        observer.feedback_reported = true;
        let delay = observer
            .first_sent_at
            .unwrap_or_else(Instant::now)
            .elapsed();
        let Some(engine) = observer.engine.upgrade() else {
            return;
        };
        engine
            .record_smart_first_rx(
                &observer.group,
                &observer.member,
                &observer.target_host,
                "UDP",
                delay,
            )
            .await;
    }

    async fn report_smart_failure(&mut self) {
        let Some(observer) = self.smart_observer.as_mut() else {
            return;
        };
        if observer.feedback_reported
            || observer.first_sent_at.is_none()
            || observer.suppress_failure.load(Ordering::Acquire)
        {
            return;
        }
        observer.feedback_reported = true;
        let Some(engine) = observer.engine.upgrade() else {
            return;
        };
        engine
            .record_smart_failure(
                &observer.group,
                &observer.member,
                &observer.target_host,
                "UDP",
            )
            .await;
    }
}

impl Drop for PolicyDatagram {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) struct UdpSessionRoute {
    pub engine: Arc<PolicyEngine>,
    pub resolver: Arc<DnsResolver>,
    pub policy: String,
    pub group: String,
    pub rule: String,
    pub leaf_name: String,
    pub leaf: LeafPolicy,
    pub smart_group: Option<String>,
    pub smart_target_host: String,
    pub group_choices: Vec<UdpGroupChoice>,
    pub dns: crate::runtime::ControlConnectionDnsDecision,
    pub pre_matching: bool,
}

pub(crate) struct UdpSessionLog {
    pub peer: String,
    pub host: String,
    pub port: u16,
    pub kind: &'static str,
    pub process: Option<crate::runtime::ControlProcessMetadata>,
    pub client: Option<crate::runtime::ControlClientMetadata>,
}

#[derive(Clone)]
pub(crate) enum UdpReplySink {
    Socks5 {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
    },
    Channel(mpsc::Sender<UdpSessionPacket>),
    Transparent(Arc<TproxyUdpReplySocket>),
}

impl UdpReplySink {
    async fn send(&self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        match self {
            Self::Socks5 { socket, client } => {
                let packet = encode_socks5_udp(host, port, payload);
                socket.send_to(&packet, client).await?;
            }
            Self::Channel(sender) => {
                sender
                    .send((host.to_string(), port, payload.to_vec()))
                    .await
                    .map_err(|_| anyhow::anyhow!("udp reply channel closed"))?;
            }
            Self::Transparent(socket) => socket.send(payload).await?,
        }
        Ok(())
    }
}

/// Handle SOCKS5 UDP ASSOCIATE after the TCP control channel is established.
pub async fn run_socks5_udp_associate<C>(
    control_tcp: C,
    peer: SocketAddr,
    requested_udp_port: u16,
    sock: UdpSocket,
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    C: AsyncRead + Unpin,
{
    let local = sock.local_addr()?;
    info!(%peer, %local, "SOCKS5 UDP ASSOCIATE ready");

    let sock = Arc::new(sock);
    let mut control = control_tcp;
    let mut ctrl_buf = [0u8; 1];
    let mut buf = vec![0u8; 65535];
    let mut sessions: HashMap<SessionKey, UdpSessionHandle> = HashMap::new();
    let mut route_cache: HashMap<(String, u16), CachedUdpRoute> = HashMap::new();
    let mut pending_policy_sweeps = HashSet::new();
    let mut client_source =
        (requested_udp_port != 0).then(|| SocketAddr::new(peer.ip(), requested_udp_port));

    loop {
        tokio::select! {
            r = control.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    debug!(%peer, "socks5 udp control closed");
                    break;
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "socks5 udp recv");
                        continue;
                    }
                };
                if !bind_udp_source(peer, &mut client_source, from) {
                    warn!(%peer, %from, "drop UDP packet outside SOCKS5 association");
                    continue;
                }
                ctx.activity.mark();
                if let Err(e) = handle_client_udp(
                    &sock,
                    &buf[..n],
                    from,
                    &ctx,
                    &engine,
                    &conn_log,
                    &mut sessions,
                    &mut route_cache,
                    &mut pending_policy_sweeps,
                ).await {
                    debug!(error = %e, "socks5 udp packet drop");
                }
            }
        }
    }
    abort_udp_sessions(&mut sessions).await;
    Ok(())
}

async fn abort_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
    abort_udp_session_handles(sessions.drain().map(|(_, session)| session)).await;
}

async fn abort_udp_session_handles(handles: impl IntoIterator<Item = UdpSessionHandle>) {
    // Start every bounded reaper before awaiting any of them. Dropping this
    // future only detaches the JoinHandles; Tokio keeps the owned reapers
    // running, so ConnectionLog cleanup remains cancellation-safe.
    let reapers = handles
        .into_iter()
        .map(|handle| handle.begin_abort().spawn_reaper())
        .collect::<Vec<_>>();
    for reaper in reapers {
        let _ = reaper.await;
    }
}

async fn reap_closed_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
    let closed = sessions
        .iter()
        .filter(|(_, handle)| handle.is_closed())
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    let reapers = closed
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .map(|handle| handle.begin_reap().spawn_reaper())
        .collect::<Vec<_>>();
    for reaper in reapers {
        let _ = reaper.await;
    }
}

async fn reclaim_closed_udp_sessions_at_capacity(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) -> bool {
    if sessions.len() < MAX_SESSIONS_PER_ASSOCIATE {
        return true;
    }
    reap_closed_udp_sessions(sessions).await;
    sessions.len() < MAX_SESSIONS_PER_ASSOCIATE
}

fn active_udp_session<'a>(
    sessions: &'a HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> Option<&'a UdpSessionHandle> {
    sessions.get(key).filter(|handle| !handle.is_closed())
}

async fn reap_inactive_udp_session(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> bool {
    let Some(handle) = sessions.remove(key) else {
        return false;
    };
    debug_assert!(handle.is_closed());
    let _ = handle.begin_reap().spawn_reaper().await;
    true
}

fn bind_udp_source(
    control_peer: SocketAddr,
    bound_source: &mut Option<SocketAddr>,
    candidate: SocketAddr,
) -> bool {
    if candidate.ip() != control_peer.ip() {
        return false;
    }
    match bound_source {
        Some(bound) => *bound == candidate,
        None => {
            *bound_source = Some(candidate);
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_udp(
    sock: &Arc<UdpSocket>,
    packet: &[u8],
    from: SocketAddr,
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    conn_log: &Arc<ConnectionLog>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    pending_policy_sweeps: &mut HashSet<String>,
) -> Result<()> {
    let (host, port, payload) = parse_socks5_udp(packet)?;
    if classify_udp_protocol(payload, port).eq_ignore_ascii_case("QUIC")
        && ctx
            .http_inspect
            .should_drop_quic(from.ip(), &host, port, payload)
    {
        debug!(%host, port, "blocked SOCKS QUIC datagram (MITM auto-quic-block)");
        return Ok(());
    }
    let cache_key = (host.clone(), port);
    let mut sweep_sessions = false;
    let mut sweep_association_sessions = false;
    let mut reconcile_policy_keys = Vec::new();
    let fresh = route_cache
        .get(&cache_key)
        .is_some_and(|cached| cached.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL);
    if !fresh {
        let protocol = route_cache.get(&cache_key).map_or_else(
            || classify_udp_protocol(payload, port),
            |route| route.protocol,
        );
        let meta = base_meta(from, ctx.in_port, &host, port, protocol);
        let matched = ctx.resolve_policy(meta).await;
        let policy = matched.policy;
        let group = group_for_policy(engine, &policy);
        let root_generation = engine
            .policy_generation(&policy)
            .with_context(|| format!("unknown UDP policy `{policy}`"))?;
        let leaf_is_current =
            cached_leaf_is_current(route_cache.get(&cache_key), &policy, root_generation);
        if leaf_is_current {
            // TTL expiry refreshes the rule match, not an otherwise-sticky
            // load-balance/smart choice for the active UDP flow.
            let cached = route_cache
                .get_mut(&cache_key)
                .context("matched UDP route cache entry disappeared")?;
            cached.policy = policy;
            cached.policy_key = policy_identity_key(&cached.policy);
            cached.rule = matched.rule;
            cached.dns = crate::runtime::inbound::connection_dns_decision(
                &host,
                &matched.resolved_addresses,
            );
            cached.pre_matching = matched.pre_matching_reject;
            cached.group = group;
            cached.proxy_target =
                (!matches!(cached.leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
                    .then_some(matched.proxy_target)
                    .flatten();
            cached.resolved_at = Instant::now();
        } else {
            // Record the generation before resolving. If state changes during
            // the await, the stored generation is already stale and the next
            // packet refreshes the leaf.
            let previous_choices = route_cache
                .get(&cache_key)
                .filter(|route| route.policy.eq_ignore_ascii_case(&policy))
                .map(|route| route.group_choices.clone());
            let resolved = if let Some(previous) = previous_choices {
                engine
                    .revalidate_datagram_leaf(&policy, &host, &previous)
                    .await?
            } else {
                engine
                    .resolve_datagram_leaf_with_resolver(&policy, &host, Some(Arc::clone(&ctx.dns)))
                    .await?
            };
            let leaf_generation = engine
                .policy_generation(&resolved.leaf_name)
                .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
            let smart_target_host = resolved
                .smart_group
                .as_ref()
                .map(|_| host.to_ascii_lowercase());
            let proxy_target = (!matches!(
                resolved.leaf.outbound,
                Outbound::Direct | Outbound::Reject(_)
            ))
            .then_some(matched.proxy_target)
            .flatten();
            let policy_key = policy_identity_key(&policy);
            if let Some(previous) = route_cache.get(&cache_key)
                && previous.policy_key != policy_key
            {
                let previous_policy_key = previous.policy_key.clone();
                pending_policy_sweeps.insert(previous_policy_key.clone());
                reconcile_policy_keys.push(previous_policy_key);
                sweep_association_sessions = true;
            }
            if !route_cache.contains_key(&cache_key) && route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES
            {
                if let Some(evicted) = reclaim_udp_route_cache_capacity(route_cache) {
                    pending_policy_sweeps.insert(evicted.policy_key.clone());
                    reconcile_policy_keys.push(evicted.policy_key);
                }
                sweep_association_sessions = true;
            }
            route_cache.insert(
                cache_key.clone(),
                CachedUdpRoute {
                    dns: crate::runtime::inbound::connection_dns_decision(
                        &host,
                        &matched.resolved_addresses,
                    ),
                    pre_matching: matched.pre_matching_reject,
                    transport_identity: Arc::new(UdpTransportIdentity {
                        policy_key: policy_key.clone(),
                        leaf_name: resolved.leaf_name.clone(),
                        leaf_generation,
                        smart_group: resolved.smart_group.clone(),
                        smart_target_host: smart_target_host.clone(),
                    }),
                    policy_key,
                    policy,
                    rule: matched.rule,
                    group,
                    leaf_name: resolved.leaf_name,
                    leaf: resolved.leaf,
                    smart_group: resolved.smart_group,
                    smart_target_host,
                    proxy_target,
                    group_choices: resolved.group_choices,
                    root_generation,
                    leaf_generation,
                    protocol,
                    resolved_at: Instant::now(),
                },
            );
            sweep_sessions = true;
        }
    } else {
        let cached = route_cache
            .get_mut(&cache_key)
            .context("fresh UDP route cache entry disappeared")?;
        sweep_sessions = refresh_cached_udp_leaf(engine, cached, &host).await?;
    }
    if sweep_sessions {
        let policy_key = route_cache[&cache_key].policy_key.clone();
        pending_policy_sweeps.insert(policy_key.clone());
        reconcile_policy_keys.push(policy_key);
    }
    reconcile_policy_keys.extend(pending_policy_sweeps.iter().cloned());
    if !reconcile_policy_keys.is_empty() {
        reconcile_policy_keys.sort_unstable();
        reconcile_policy_keys.dedup();
        reconcile_pending_policy_sessions(
            engine,
            from,
            route_cache,
            sessions,
            pending_policy_sweeps,
            reconcile_policy_keys,
        )
        .await;
    }
    if sweep_association_sessions {
        retire_unreferenced_association_sessions(from, route_cache, sessions).await;
    }

    let route = &route_cache[&cache_key];
    let key = udp_session_key(from, route);
    let wire_host = proxy_target_host(&host, route.proxy_target, &route.leaf.outbound);

    if let Some(handle) = active_udp_session(sessions, &key) {
        return handle.try_send(wire_host, port, payload.to_vec());
    }

    // Only the current key is checked on the packet hot path. If it closed,
    // reap its real outcome before replacing it; unrelated sessions are
    // scanned only when the association reaches its hard capacity.
    reap_inactive_udp_session(sessions, &key).await;
    if !reclaim_closed_udp_sessions_at_capacity(sessions).await {
        bail!("too many UDP sessions for this association");
    }

    let handle = open_udp_session(
        UdpReplySink::Socks5 {
            socket: Arc::clone(sock),
            client: from,
        },
        UdpSessionLog {
            peer: from.to_string(),
            host: route.leaf_name.clone(),
            port: 0,
            kind: "socks5-udp-session",
            process: Some(ctx.process.control()),
            client: None,
        },
        UdpSessionRoute {
            engine: Arc::clone(engine),
            resolver: Arc::clone(&ctx.dns),
            policy: route.policy.clone(),
            group: route.group.clone(),
            rule: route.rule.clone(),
            leaf_name: route.leaf_name.clone(),
            leaf: route.leaf.clone(),
            smart_group: route.smart_group.clone(),
            smart_target_host: host.clone(),
            group_choices: route.group_choices.clone(),
            dns: route.dns.clone(),
            pre_matching: route.pre_matching,
        },
        conn_log.clone(),
        ctx.udp_session_idle_timeout,
        engine.dial_options(),
        None,
    )
    .await?;
    handle.try_send(wire_host, port, payload.to_vec())?;
    sessions.insert(key, handle);
    Ok(())
}

async fn reconcile_pending_policy_sessions(
    engine: &Arc<PolicyEngine>,
    from: SocketAddr,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    pending_policy_sweeps: &mut HashSet<String>,
    policy_keys: Vec<String>,
) {
    // Persist every intent before the first await. If one policy refresh
    // errors or this packet future is cancelled, later keys still retry on a
    // subsequent association packet instead of losing their sweep request.
    pending_policy_sweeps.extend(policy_keys.iter().cloned());
    for policy_key in policy_keys {
        if let Err(error) = reconcile_policy_sessions(
            engine,
            from,
            &policy_key,
            route_cache,
            sessions,
            pending_policy_sweeps,
        )
        .await
        {
            debug!(%policy_key, %error, "defer UDP policy session reconciliation");
        }
    }
}

fn evict_oldest_udp_route(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    let oldest = route_cache
        .iter()
        .min_by_key(|(_, route)| route.resolved_at)
        .map(|(destination, _)| destination.clone())?;
    route_cache.remove(&oldest)
}

fn reclaim_udp_route_cache_capacity(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    (route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES)
        .then(|| evict_oldest_udp_route(route_cache))
        .flatten()
}

async fn refresh_cached_udp_leaf(
    engine: &Arc<PolicyEngine>,
    route: &mut CachedUdpRoute,
    host: &str,
) -> Result<bool> {
    let root_generation = engine
        .policy_generation_by_key(&route.policy_key)
        .with_context(|| format!("unknown UDP policy `{}`", route.policy))?;
    if route.root_generation == root_generation {
        return Ok(false);
    }
    let resolved = engine
        .revalidate_datagram_leaf(&route.policy, host, &route.group_choices)
        .await?;
    let leaf_generation = engine
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
    route.leaf_name = resolved.leaf_name;
    route.leaf = resolved.leaf;
    route.smart_group = resolved.smart_group;
    route.smart_target_host = route
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    route.group_choices = resolved.group_choices;
    route.root_generation = root_generation;
    route.leaf_generation = leaf_generation;
    let identity = UdpTransportIdentity {
        policy_key: route.policy_key.clone(),
        leaf_name: route.leaf_name.clone(),
        leaf_generation: route.leaf_generation,
        smart_group: route.smart_group.clone(),
        smart_target_host: route.smart_target_host.clone(),
    };
    if route.transport_identity.as_ref() != &identity {
        route.transport_identity = Arc::new(identity);
    }
    // Even when the concrete leaf remains sticky, callers must run a stable
    // policy-wide sweep so sessions for other destinations are not stranded.
    Ok(true)
}

/// Revalidate every cached destination for one root policy before retiring
/// sessions. A generation bump may leave Smart/load-balance choices sticky,
/// so treating not-yet-refreshed entries as unreferenced would interrupt live
/// flows whose concrete transport did not change.
#[cfg(test)]
async fn refresh_cached_policy_routes(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Result<bool> {
    refresh_cached_policy_routes_by_key(engine, &policy_identity_key(policy), route_cache).await
}

async fn refresh_cached_policy_routes_by_key(
    engine: &Arc<PolicyEngine>,
    policy_key: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Result<bool> {
    let generation = engine
        .policy_generation_by_key(policy_key)
        .with_context(|| format!("unknown UDP policy key `{policy_key}`"))?;
    let stale = route_cache
        .iter()
        .filter(|(_, route)| route.policy_key == policy_key && route.root_generation != generation)
        .map(|(destination, _)| destination.clone())
        .collect::<Vec<_>>();

    for destination in stale {
        let host = destination.0.clone();
        let route = route_cache
            .get_mut(&destination)
            .context("cached UDP route disappeared during policy refresh")?;
        refresh_cached_udp_leaf(engine, route, &host).await?;
    }

    // Generations only increase, so a different value means selection/health
    // changed during the batch. Skip retirement rather than judging a mixed
    // snapshot; the next packet retries with the new stable generation.
    Ok(engine.policy_generation_by_key(policy_key) == Some(generation))
}

async fn reconcile_policy_sessions(
    engine: &Arc<PolicyEngine>,
    from: SocketAddr,
    policy_key: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    pending_policy_sweeps: &mut HashSet<String>,
) -> Result<()> {
    let has_routes = route_cache
        .values()
        .any(|route| route.policy_key == policy_key);
    if !has_routes || refresh_cached_policy_routes_by_key(engine, policy_key, route_cache).await? {
        retire_unreferenced_policy_sessions_by_key(from, policy_key, route_cache, sessions).await;
        pending_policy_sweeps.remove(policy_key);
    } else {
        // Policy-level dirtiness survives TTL rematches and destination cache
        // updates. The next packet for any destination under this policy will
        // retry the stable batch before another retirement decision.
        pending_policy_sweeps.insert(policy_key.to_string());
    }
    Ok(())
}

fn cached_leaf_is_current(
    route: Option<&CachedUdpRoute>,
    policy: &str,
    root_generation: u64,
) -> bool {
    route.is_some_and(|route| {
        route.policy.eq_ignore_ascii_case(policy) && route.root_generation == root_generation
    })
}

fn udp_session_key(from: SocketAddr, route: &CachedUdpRoute) -> SessionKey {
    SessionKey {
        client: from,
        transport: Arc::clone(&route.transport_identity),
    }
}

#[cfg(test)]
async fn retire_unreferenced_policy_sessions(
    from: SocketAddr,
    policy: &str,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let policy_key = policy_identity_key(policy);
    retire_unreferenced_policy_sessions_by_key(from, &policy_key, route_cache, sessions).await;
}

async fn retire_unreferenced_policy_sessions_by_key(
    from: SocketAddr,
    policy_key: &str,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let referenced = route_cache
        .values()
        .filter(|route| route.policy_key == policy_key)
        .map(|route| udp_session_key(from, route))
        .collect::<std::collections::HashSet<_>>();
    let stale = sessions
        .keys()
        .filter(|key| {
            key.client == from
                && key.transport.policy_key == policy_key
                && !referenced.contains(*key)
        })
        .cloned()
        .collect::<Vec<_>>();
    let handles = stale
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .collect::<Vec<_>>();
    // Superseded transports must not linger until the idle timeout. Begin all
    // aborts first and reap them concurrently under the same bounded grace,
    // so a full 256-session association cannot accumulate 256 deadlines.
    abort_udp_session_handles(handles).await;
}

async fn retire_unreferenced_association_sessions(
    from: SocketAddr,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let referenced = route_cache
        .values()
        .map(|route| udp_session_key(from, route))
        .collect::<std::collections::HashSet<_>>();
    let stale = sessions
        .keys()
        .filter(|key| key.client == from && !referenced.contains(*key))
        .cloned()
        .collect::<Vec<_>>();
    let handles = stale
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .collect::<Vec<_>>();
    abort_udp_session_handles(handles).await;
}

pub(crate) async fn open_udp_session(
    reply_sink: UdpReplySink,
    log: UdpSessionLog,
    route: UdpSessionRoute,
    conn_log: Arc<ConnectionLog>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<UdpSessionHandle> {
    let UdpSessionRoute {
        engine,
        resolver,
        policy,
        group,
        rule,
        leaf_name,
        leaf,
        smart_group,
        smart_target_host,
        group_choices,
        dns,
        pre_matching,
    } = route;
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let mut datagram = open_leaf_datagram(
        &engine,
        &leaf_name,
        leaf,
        vec![policy.clone()],
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            smart: smart_group.map(|group| SmartDatagramContext {
                group,
                target_host: smart_target_host,
            }),
            resolvers: DatagramResolvers {
                target: Some(Arc::clone(&resolver)),
                probe: Some(resolver),
                suppress_smart_failure: Arc::clone(&suppress_smart_failure),
            },
        },
    )
    .await?;
    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (stop, mut stopped) = oneshot::channel();
    let outcome = Arc::new(Mutex::new(None));
    let task_outcome = Arc::clone(&outcome);
    let mut connection = conn_log
        .start(log.peer, log.host, log.port, policy.clone(), log.kind)
        .await;
    let cid = connection.id();
    conn_log.set_process_metadata(cid, log.process).await;
    conn_log.set_client_metadata(cid, log.client).await;
    let mut policy_chain = vec![policy.clone()];
    for choice in &group_choices {
        if !policy_chain
            .last()
            .is_some_and(|name| name.eq_ignore_ascii_case(&choice.group))
        {
            policy_chain.push(choice.group.clone());
        }
        if !policy_chain
            .last()
            .is_some_and(|name| name.eq_ignore_ascii_case(&choice.member))
        {
            policy_chain.push(choice.member.clone());
        }
    }
    if !policy_chain
        .last()
        .is_some_and(|name| name.eq_ignore_ascii_case(&leaf_name))
    {
        policy_chain.push(leaf_name.clone());
    }
    let mut route_decision = crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
        policy_chain,
        Some(leaf_name.clone()),
    );
    for step in &mut route_decision.group_steps {
        step.manual = group_choices
            .iter()
            .find(|choice| choice.group.eq_ignore_ascii_case(&step.group))
            .map(|choice| choice.manual);
    }
    conn_log
        .record_decision_trace(
            cid,
            crate::runtime::ControlConnectionDecisionTrace {
                rule: rule.clone(),
                rule_policy: policy.clone(),
                pre_matching,
                dns,
                route: route_decision,
            },
        )
        .await;
    connection.delegate_drop_cleanup();
    let task_conn_log = Arc::clone(&conn_log);
    let activity = connection.activity_marker();
    let span = tracing::error_span!(
        "data_plane",
        connection = cid,
        group = %group,
        policy = %leaf_name,
        rule = %rule
    );

    let task = tokio::spawn(
        async move {
            let _permit = permit;
            info!(leaf = %leaf_name, kind = log.kind, "UDP session");
            let mut rx = rx;
            let operation = async {
                loop {
                    tokio::select! {
                        message = rx.recv() => {
                            let Some((host, port, payload)) = message else {
                                break;
                            };
                            activity.mark();
                            activity.add_upload_bytes(payload.len());
                            datagram.send(host, port, payload).await?;
                        }
                        reply = datagram.recv() => {
                            let (host, port, payload) = reply?;
                            activity.mark();
                            activity.add_download_bytes(payload.len());
                            activity.record_first_remote_byte();
                            reply_sink.send(&host, port, &payload).await?;
                        }
                        _ = tokio::time::sleep(idle_timeout) => {
                            if rx.is_empty() {
                                break;
                            }
                        }
                        _ = &mut stopped => break,
                    }
                }
                Ok(())
            };
            let result = connection.run(operation).await;
            let outcome = UdpSessionOutcome {
                ok: result.is_ok(),
                error: result.err().as_ref().map(format_error_chain),
            };
            *task_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome.clone());
            // Publish the outcome and release transport resources before
            // closing the receiver. Another runtime worker can observe
            // `tx.is_closed()` immediately.
            drop(datagram);
            drop(reply_sink);
            drop(stopped);
            drop(_permit);
            drop(rx);
            task_conn_log.finish(cid, outcome.ok, outcome.error).await;
        }
        .instrument(span),
    );

    Ok(UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure,
        tracking: Some(UdpSessionTracking {
            conn_log,
            id: cid,
            outcome,
        }),
    })
}

pub(crate) fn open_policy_datagram<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> PolicyDatagramFuture<'a> {
    open_policy_datagram_inner(
        engine,
        policy,
        target_host,
        chain,
        idle_timeout,
        dial_options,
        DatagramResolvers {
            target: None,
            probe: probe_resolver,
            suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        },
    )
}

/// Open a datagram path for an observational health probe. Unlike ordinary
/// traffic, an unsupported leaf is reported as a probe failure instead of
/// applying the configured runtime DIRECT fallback.
pub(crate) fn open_policy_probe_datagram<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> PolicyDatagramFuture<'a> {
    Box::pin(async move {
        if chain
            .iter()
            .any(|visited| visited.eq_ignore_ascii_case(policy))
        {
            let mut cycle = chain;
            cycle.push(policy.to_string());
            bail!("UDP policy chain cycle: {}", cycle.join(" -> "));
        }
        if chain.len() >= 64 {
            bail!("UDP policy chain is deeper than 64 nodes at `{policy}`");
        }
        let mut chain = chain;
        chain.push(policy.to_string());
        let resolved = engine
            .resolve_udp_leaf_with_resolver(policy, target_host, probe_resolver.clone())
            .await?;
        if resolved.leaf.outbound.is_reject() || !resolved.leaf.outbound.udp_capable() {
            bail!("policy `{}` does not support UDP relay", resolved.leaf_name);
        }
        open_leaf_datagram(
            engine,
            &resolved.leaf_name,
            resolved.leaf,
            chain,
            idle_timeout,
            dial_options,
            OpenDatagramContext {
                smart: resolved.smart_group.map(|group| SmartDatagramContext {
                    group,
                    target_host: target_host.to_string(),
                }),
                resolvers: DatagramResolvers {
                    target: None,
                    probe: probe_resolver,
                    suppress_smart_failure: Arc::new(AtomicBool::new(true)),
                },
            },
        )
        .await
    })
}

/// Open an already resolved concrete leaf for a group-scoped health probe.
pub(crate) async fn open_leaf_probe_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> Result<PolicyDatagram> {
    if leaf.outbound.is_reject() || !leaf.outbound.udp_capable() {
        bail!("policy `{leaf_name}` does not support UDP relay");
    }
    open_leaf_datagram(
        engine,
        leaf_name,
        leaf,
        chain,
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            smart: None,
            resolvers: DatagramResolvers {
                target: None,
                probe: probe_resolver,
                suppress_smart_failure: Arc::new(AtomicBool::new(true)),
            },
        },
    )
    .await
}

fn open_policy_datagram_inner<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    resolvers: DatagramResolvers,
) -> PolicyDatagramFuture<'a> {
    Box::pin(async move {
        if chain
            .iter()
            .any(|visited| visited.eq_ignore_ascii_case(policy))
        {
            chain.push(policy.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        if chain.len() >= 64 {
            bail!("UDP policy chain is deeper than 64 nodes at `{policy}`");
        }
        chain.push(policy.to_string());
        let resolved = engine
            .resolve_datagram_leaf_with_resolver(policy, target_host, resolvers.probe.clone())
            .await?;
        open_leaf_datagram(
            engine,
            &resolved.leaf_name,
            resolved.leaf,
            chain,
            idle_timeout,
            dial_options,
            OpenDatagramContext {
                smart: resolved.smart_group.map(|group| SmartDatagramContext {
                    group,
                    target_host: target_host.to_string(),
                }),
                resolvers,
            },
        )
        .await
    })
}

async fn open_leaf_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    context: OpenDatagramContext,
) -> Result<PolicyDatagram> {
    let OpenDatagramContext { smart, resolvers } = context;
    let suppress_smart_failure = Arc::clone(&resolvers.suppress_smart_failure);
    if !chain
        .last()
        .is_some_and(|policy| policy.eq_ignore_ascii_case(leaf_name))
    {
        if chain
            .iter()
            .any(|policy| policy.eq_ignore_ascii_case(leaf_name))
        {
            chain.push(leaf_name.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        chain.push(leaf_name.to_string());
    }
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    match &leaf.outbound {
        Outbound::Socks5 {
            udp_relay: false, ..
        } => bail!("SOCKS5 UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            plugin: Some(_), ..
        } => bail!("classic SIP003 plugins carry TCP only for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            udp_relay: false, ..
        } => bail!("Shadowsocks UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::H2Connect {
            udp_relay: false, ..
        } => bail!("h2-connect UDP relay is disabled for policy `{leaf_name}`"),
        _ => {}
    }
    let opts = leaf.physical_dial_options(dial_options);

    let wireguard_session = if let Outbound::WireGuard(config) = &leaf.outbound {
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|policy| !policy.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        if let Some(underlying) = underlying.as_deref()
            && let Some(cycle_start) = chain
                .iter()
                .position(|visited| visited.eq_ignore_ascii_case(underlying))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let config = Arc::clone(config);
        Some(
            crate::runtime::outbound::wireguard::session_reused(
                scope,
                Arc::clone(&config),
                opts.ecn,
                || async {
                    if let Some(underlying) = underlying.as_deref() {
                        let mut transports = Vec::with_capacity(config.peers().len());
                        for peer in config.peers() {
                            let datagram = open_policy_datagram_inner(
                                engine,
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                idle_timeout,
                                dial_options,
                                DatagramResolvers {
                                    target: None,
                                    probe: resolvers.probe.clone(),
                                    suppress_smart_failure: Arc::clone(
                                        &resolvers.suppress_smart_failure,
                                    ),
                                },
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                    peer.endpoint_host(),
                                    peer.endpoint_port()
                                )
                            })?;
                            transports.push(
                                crate::runtime::outbound::wireguard::PeerTransport::Policy(
                                    datagram,
                                ),
                            );
                        }
                        Ok(transports)
                    } else {
                        crate::runtime::outbound::wireguard::prepare_direct_transports(
                            &config,
                            resolvers.probe.clone(),
                        )
                        .await
                    }
                },
            )
            .await?,
        )
    } else {
        None
    };

    let tailscale_session = if let Outbound::Tailscale(config) = &leaf.outbound {
        if leaf.shadow_tls.is_some() {
            bail!("Tailscale policy `{leaf_name}` cannot use ShadowTLS");
        }
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let underlying_dial = underlying.map(|underlying| {
            let engine = Arc::downgrade(engine);
            let chain = chain.clone();
            let probe_resolver = resolvers.probe.clone();
            Arc::new(move |host: String, port: u16| {
                let engine = engine.clone();
                let underlying = underlying.clone();
                let chain = chain.clone();
                let probe_resolver = probe_resolver.clone();
                Box::pin(async move {
                    let engine = engine
                        .upgrade()
                        .context("Tailscale policy engine stopped")?;
                    engine
                        .dial_chained(&underlying, &host, port, chain, probe_resolver)
                        .await
                })
                    as std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<crate::runtime::stream::AnyStream>,
                                > + Send
                                + 'static,
                        >,
                    >
            }) as crate::runtime::outbound::tailscale::UnderlyingDial
        });
        Some(
            crate::runtime::outbound::tailscale::session_reused(
                scope,
                Arc::clone(config),
                engine.runtime_directories(),
                opts,
                underlying_dial,
                engine.tailscale_route_sink(leaf_name, config),
                engine.tailscale_control_dial(leaf_name),
            )
            .await?,
        )
    } else {
        None
    };

    let external_process = if let Outbound::External(config) = &leaf.outbound {
        if !config.udp_relay() {
            bail!("external policy `{leaf_name}` requires udp-relay=true for UDP");
        }
        if leaf.underlying.is_some() {
            bail!("external policy `{leaf_name}` cannot use underlying-proxy");
        }
        if leaf.shadow_tls.is_some() {
            bail!("external policy `{leaf_name}` cannot use ShadowTLS");
        }
        Some(
            crate::runtime::outbound::external::process_reused(
                format!("{:p}:{leaf_name}", Arc::as_ptr(engine)),
                Arc::clone(config),
                engine.runtime_directories(),
            )
            .await?,
        )
    } else {
        None
    };

    let prepared = if wireguard_session.is_some()
        || tailscale_session.is_some()
        || external_process.is_some()
    {
        PreparedUnderlying::None
    } else if let Some(underlying) = leaf.underlying.as_deref() {
        if let Some(cycle_start) = chain
            .iter()
            .position(|visited| visited.eq_ignore_ascii_case(underlying))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        // The target resolver belongs to the original user destination. An
        // underlying policy dials a proxy endpoint instead, so clear only that
        // resolver to preserve bootstrap semantics. The probe resolver remains
        // available for health checks of groups expanded below this boundary.
        match &leaf.outbound {
            Outbound::Shadowsocks { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Hysteria2 { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Tuic { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Masque {
                server,
                port_hopping,
                ..
            } => {
                if port_hopping.is_some() {
                    bail!("MASQUE port-hopping cannot be combined with underlying-proxy");
                }
                PreparedUnderlying::Datagram(
                    open_policy_datagram_inner(
                        engine,
                        underlying,
                        server,
                        chain,
                        idle_timeout,
                        dial_options,
                        DatagramResolvers {
                            target: None,
                            probe: resolvers.probe.clone(),
                            suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                        },
                    )
                    .await
                    .with_context(|| {
                        format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                    })?,
                )
            }
            Outbound::Socks5 { server, port, .. } => {
                let control = engine
                    .dial_chained(
                        underlying,
                        server,
                        *port,
                        chain.clone(),
                        resolvers.probe.clone(),
                    )
                    .await
                    .with_context(|| {
                        format!("SOCKS5 control underlying-proxy `{underlying}` for `{leaf_name}`")
                    })?;
                let datagram = open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("SOCKS5 datagram underlying-proxy `{underlying}` for `{leaf_name}`")
                })?;
                PreparedUnderlying::Socks5 { control, datagram }
            }
            Outbound::Trojan { server, port, .. } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: *port,
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Snell {
                server,
                port,
                udp_port,
                version: 5,
                ..
            } => {
                let datagram = DatagramUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    chain: chain.clone(),
                    idle_timeout,
                    dial_options,
                    resolvers: DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                };
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: udp_port.unwrap_or(*port),
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: Some(datagram),
                })
            }
            Outbound::Snell {
                server,
                port,
                udp_port,
                ..
            }
            | Outbound::SnellV6 {
                server,
                port,
                udp_port,
                ..
            } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: udp_port.unwrap_or(*port),
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Vmess { server, port, .. }
            | Outbound::AnyTls { server, port, .. }
            | Outbound::H2Connect { server, port, .. } => {
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: *port,
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: None,
                })
            }
            _ => bail!(
                "UDP policy `{leaf_name}` cannot use underlying-proxy `{underlying}` with its current transport"
            ),
        }
    } else {
        PreparedUnderlying::None
    };

    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (reply_tx, reply_rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (done_tx, done) = oneshot::channel();
    let session = PreparedOutboundSession {
        outbound: leaf.outbound,
        shadow_tls: leaf.shadow_tls,
        underlying: prepared,
        reuse_scope: engine.reusable_transport_scope(leaf_name, leaf.underlying.as_deref()),
        idle_timeout,
        opts,
        resolver: resolvers.target,
        wireguard_session,
        tailscale_session,
        external_process,
    };
    let task = tokio::spawn(async move {
        let result = run_outbound_session(session, UdpReplySink::Channel(reply_tx), rx).await;
        let _ = done_tx.send(result);
    });
    Ok(PolicyDatagram {
        tx,
        rx: reply_rx,
        done,
        task,
        smart_observer: smart.map(|context| SmartDatagramObserver {
            engine: Arc::downgrade(engine),
            group: context.group,
            member: leaf_name.to_string(),
            target_host: context.target_host,
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::clone(&suppress_smart_failure),
        }),
    })
}

struct PreparedOutboundSession {
    outbound: Outbound,
    shadow_tls: Option<ShadowTlsConfig>,
    underlying: PreparedUnderlying,
    reuse_scope: String,
    idle_timeout: Duration,
    opts: DialOptions,
    resolver: Option<Arc<DnsResolver>>,
    wireguard_session: Option<Arc<crate::runtime::outbound::wireguard::WireGuardSession>>,
    tailscale_session: Option<Arc<crate::runtime::outbound::tailscale::TailscaleSession>>,
    external_process: Option<Arc<crate::runtime::outbound::external::ExternalProcess>>,
}

async fn run_outbound_session(
    session: PreparedOutboundSession,
    reply_sink: UdpReplySink,
    rx: mpsc::Receiver<UdpSessionPacket>,
) -> Result<()> {
    let PreparedOutboundSession {
        outbound,
        shadow_tls,
        underlying,
        reuse_scope,
        idle_timeout,
        opts,
        resolver,
        wireguard_session,
        tailscale_session,
        external_process,
    } = session;
    match outbound {
        Outbound::Direct => match underlying {
            PreparedUnderlying::None => {
                session_direct(reply_sink, rx, idle_timeout, opts, resolver).await
            }
            PreparedUnderlying::Datagram(_)
            | PreparedUnderlying::Stream(_)
            | PreparedUnderlying::Socks5 { .. } => {
                bail!("DIRECT cannot have an underlying datagram transport")
            }
        },
        Outbound::Reject(policy) => Err(crate::runtime::reject::RejectError::new(policy).into()),
        Outbound::Shadowsocks {
            server,
            port: sport,
            udp_port,
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                bail!("classic SIP003 plugins do not carry Shadowsocks UDP");
            }
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::Stream(_) => {
                    bail!("invalid stream transport prepared for Shadowsocks")
                }
                PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid SOCKS5 transport prepared for Shadowsocks")
                }
            };
            session_ss(
                reply_sink,
                &server,
                udp_port.unwrap_or(sport),
                method,
                &password,
                underlying,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Socks5 {
            server,
            port: sport,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            udp_relay: _,
        } => {
            let (control, datagram) = match underlying {
                PreparedUnderlying::None => (None, None),
                PreparedUnderlying::Socks5 { control, datagram } => (Some(control), Some(datagram)),
                PreparedUnderlying::Datagram(_) => {
                    bail!("SOCKS5 requires both stream and datagram underlying transports")
                }
                PreparedUnderlying::Stream(_) => {
                    bail!("SOCKS5 requires both stream and datagram underlying transports")
                }
            };
            session_socks5(
                reply_sink,
                &server,
                sport,
                username.as_deref(),
                password.as_deref(),
                tls,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                shadow_tls.as_ref(),
                control,
                datagram,
                None,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Trojan {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            ws,
            ws_path,
            ws_headers,
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Trojan")
                }
            };
            let transport = Some(
                dial_shadowable_stream(
                    transport.as_ref(),
                    &server,
                    sport,
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?,
            );
            session_trojan(
                reply_sink,
                &server,
                sport,
                &password,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                ws,
                ws_path.as_deref(),
                ws_headers.as_deref(),
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::H2Connect {
            server,
            port: sport,
            username,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            headers,
            max_streams,
            udp_relay,
            trust_tunnel,
            h3: _,
        } => {
            if !udp_relay || trust_tunnel {
                bail!("h2-connect requires udp-relay=true for CONNECT-UDP");
            }
            if shadow_tls.is_some() {
                bail!("h2-connect CONNECT-UDP does not support ShadowTLS");
            }
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for h2-connect")
                }
            };
            let cfg = crate::runtime::outbound::h2_connect::H2ConnectConfig {
                server,
                port: sport,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                headers,
                max_streams,
                trust_tunnel,
            };
            session_h2_connect_udp(
                reply_sink,
                cfg,
                transport,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Masque {
            server,
            port: sport,
            username,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
        } => {
            if shadow_tls.is_some() {
                bail!("MASQUE CONNECT-UDP does not support ShadowTLS");
            }
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for MASQUE")
                }
            };
            let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                server,
                port: sport,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                client_identity,
                server_cert_verify_name,
                headers: None,
                max_streams: 0,
                alpn,
                port_hopping,
            };
            session_masque_connect_udp(
                reply_sink,
                config,
                reuse_scope,
                underlying,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Hysteria2 {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
            salamander,
            gecko,
            download_bandwidth,
            upload_bandwidth,
        } => {
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for Hysteria2")
                }
            };
            let down = download_bandwidth
                .as_deref()
                .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps);
            let up = upload_bandwidth
                .as_deref()
                .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps)
                .or(down);
            let cfg = Hy2Config {
                server,
                port: sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
                salamander,
                gecko,
                download_bandwidth_bps: down,
                upload_bandwidth_bps: up,
            };
            session_hy2(
                reply_sink,
                cfg,
                underlying,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Tuic {
            server,
            port: sport,
            token,
            uuid,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
        } => {
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for TUIC")
                }
            };
            let cfg = TuicConfig {
                server,
                port: sport,
                token,
                uuid,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
            };
            session_tuic(
                reply_sink,
                cfg,
                underlying,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Snell {
            server,
            port: sport,
            udp_port,
            psk,
            version,
            ..
        } => {
            if version < 3 {
                bail!("Snell v{version} does not support UDP relay (v3+)");
            }
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(stream) => Some(stream),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Snell")
                }
            };
            session_snell(
                reply_sink,
                &server,
                udp_port.unwrap_or(sport),
                &psk,
                version,
                shadow_tls,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::SnellV6 {
            server,
            port: sport,
            udp_port,
            psk,
            user_key,
            mode,
            ..
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(stream) => Some(stream),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Snell v6")
                }
            };
            let transport = Some(
                dial_shadowable_stream(
                    transport.as_ref(),
                    &server,
                    udp_port.unwrap_or(sport),
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?,
            );
            let client = crate::runtime::outbound::snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                mode,
            );
            session_snell_v6(
                reply_sink,
                client,
                server.as_str(),
                udp_port.unwrap_or(sport),
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::AnyTls {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            reuse,
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for AnyTLS")
                }
            };
            session_anytls(
                reply_sink,
                &server,
                sport,
                &password,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                reuse,
                shadow_tls,
                reuse_scope,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Vmess {
            server,
            port: sport,
            uuid,
            security,
            tls,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            aead,
            ws,
            ws_path,
            ws_headers,
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for VMess")
                }
            };
            session_vmess(
                reply_sink,
                &server,
                sport,
                &uuid,
                security,
                tls,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                !aead,
                ws,
                ws_path.as_deref(),
                ws_headers.as_deref(),
                shadow_tls,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::WireGuard(_) => {
            let session = wireguard_session
                .context("WireGuard UDP session was not prepared by the policy engine")?;
            let mut datagram = session.open_udp().await?;
            let mut rx = rx;
            loop {
                tokio::select! {
                    packet = rx.recv() => {
                        let Some((host, port, payload)) = packet else {
                            return Ok(());
                        };
                        datagram.send(&host, port, &payload).await?;
                    }
                    reply = datagram.recv() => {
                        let (host, port, payload) = reply?;
                        reply_sink.send(&host, port, &payload).await?;
                    }
                    _ = tokio::time::sleep(idle_timeout) => {
                        if rx.is_empty() {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Outbound::Tailscale(_) => {
            let session = tailscale_session
                .context("Tailscale UDP session was not prepared by the policy engine")?;
            let _lease = session.lease();
            match underlying {
                PreparedUnderlying::None => {}
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::Stream(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("Tailscale received an unexpected prepared underlying transport")
                }
            }
            let address = session.socks_address();
            session_socks5(
                reply_sink,
                &address.ip().to_string(),
                address.port(),
                None,
                None,
                false,
                None,
                false,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                Some(Arc::clone(&session)),
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::External(_) => {
            let process = external_process
                .context("external UDP process was not prepared by the policy engine")?;
            match underlying {
                PreparedUnderlying::None => {}
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::Stream(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("external received an unexpected prepared underlying transport")
                }
            }
            let control = process.connect_local(opts.timeout).await?;
            session_socks5(
                reply_sink,
                &std::net::Ipv4Addr::LOCALHOST.to_string(),
                0,
                None,
                None,
                false,
                None,
                false,
                None,
                &[],
                None,
                None,
                None,
                Some(control),
                None,
                None,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        other => bail!(
            "udp relay not implemented for {:?}",
            std::mem::discriminant(&other)
        ),
    }
}

#[allow(clippy::too_many_arguments)] // mirrors the AnyTLS policy parameters
async fn session_anytls(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    reuse: bool,
    shadow_tls: Option<ShadowTlsConfig>,
    reuse_scope: String,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let custom_transport = transport.is_some() || shadow_tls.is_some();
    let stream = if custom_transport && reuse {
        let reuse_scope = transport
            .as_ref()
            .map(|transport| transport.reuse_scope.clone())
            .unwrap_or(reuse_scope);
        crate::runtime::outbound::anytls::dial_anytls_udp_over_reused(
            reuse_scope,
            server,
            sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
            || async move {
                let stream = dial_shadowable_stream(
                    transport.as_ref(),
                    server,
                    sport,
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?;
                crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
                    stream,
                    server,
                    sni,
                    skip_cert_verify,
                    server_cert_fingerprint_sha256,
                    alpn,
                    verify_name,
                    client_identity,
                )
                .await
                .context("AnyTLS UDP TLS over underlying-proxy")
            },
        )
        .await?
    } else if custom_transport {
        let stream =
            dial_shadowable_stream(transport.as_ref(), server, sport, shadow_tls.as_ref(), opts)
                .await?;
        let stream =
            crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
                stream,
                server,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
            )
            .await
            .context("AnyTLS UDP TLS over underlying-proxy")?;
        crate::runtime::outbound::anytls::dial_anytls_udp_over(stream, password).await?
    } else {
        crate::runtime::outbound::anytls::dial_anytls_udp(
            server,
            sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
            &reuse_scope,
            reuse,
            opts,
        )
        .await?
    };

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (packet_tx, mut packet_rx) = mpsc::channel::<Result<UdpSessionPacket>>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let packet = crate::runtime::outbound::anytls::read_uot_datagram(&mut reader).await;
            let failed = packet.is_err();
            if packet_tx.send(packet).await.is_err() || failed {
                break;
            }
        }
    });

    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let frame = match crate::runtime::outbound::anytls::encode_uot_datagram(
                    &host,
                    port,
                    &payload,
                ) {
                    Ok(frame) => frame,
                    Err(error) => break Err(error),
                };
                if let Err(error) = writer
                    .write_all(&frame)
                    .await
                    .context("write AnyTLS UoT datagram")
                {
                    break Err(error);
                }
            }
            packet = packet_rx.recv() => {
                let Some(packet) = packet else {
                    break Err(anyhow::anyhow!("AnyTLS UoT reader stopped"));
                };
                let (host, port, payload) = match packet {
                    Ok(packet) => packet,
                    Err(error) => break Err(error),
                };
                if let Err(error) = reply_sink.send(&host, port, &payload).await {
                    break Err(error);
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() {
                    break Ok(());
                }
            }
        }
    };
    reader_task.abort();
    let _ = reader_task.await;
    let _ = writer.shutdown().await;
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmessUdpFailureStage {
    WriteDatagram,
    Flush,
}

fn vmess_udp_failure_drops_tunnel(stage: VmessUdpFailureStage, error: &std::io::Error) -> bool {
    stage == VmessUdpFailureStage::Flush || error.kind() != std::io::ErrorKind::InvalidInput
}

#[derive(Clone)]
struct VmessUdpDial {
    server: String,
    sport: u16,
    uuid: String,
    security: crate::runtime::outbound::vmess::VmessSecurity,
    use_tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    verify_name: Option<String>,
    client_identity: Option<crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<String>,
    ws_headers: Option<String>,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
}

/// Per-destination VMess UDP (CMD=0x02) tunnels multiplexed on one policy session.
#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_vmess(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    uuid: &str,
    security: crate::runtime::outbound::vmess::VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let dial = VmessUdpDial {
        server: server.to_string(),
        sport,
        uuid: uuid.to_string(),
        security,
        use_tls,
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned(),
        legacy,
        ws,
        ws_path: ws_path.map(str::to_string),
        ws_headers: ws_headers.map(str::to_string),
        shadow_tls,
        transport,
        opts,
    };
    let mut destinations: HashMap<(String, u16), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut flows = tokio::task::JoinSet::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let result = loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break Ok(()); };
                let key = (host.clone(), port);
                let sender = match destinations.get(&key) {
                    Some(sender) => sender.clone(),
                    None => {
                        if destinations.len() >= MAX_VMESS_UDP_FLOWS_PER_SESSION {
                            break Err(anyhow::anyhow!(
                                "VMess UDP destination limit ({MAX_VMESS_UDP_FLOWS_PER_SESSION}) reached"
                            ));
                        }
                        let (flow_tx, flow_rx) = mpsc::channel(8);
                        let flow_key = key.clone();
                        let flow_dial = dial.clone();
                        let replies = flow_reply_tx.clone();
                        flows.spawn(async move {
                            let result = vmess_udp_flow(flow_dial, flow_key.clone(), flow_rx, replies).await;
                            (flow_key, result)
                        });
                        destinations.insert(key.clone(), flow_tx.clone());
                        flow_tx
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("VMess UDP reply channel closed"));
                };
                if let Err(error) = reply_sink.send(&host, port, &payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "VMess UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "VMess UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("VMess UDP flow set stopped")),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    result
}

async fn vmess_udp_flow(
    dial: VmessUdpDial,
    destination: (String, u16),
    rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let tunnel = if dial.transport.is_some() || dial.shadow_tls.is_some() {
        let stream = dial_shadowable_stream(
            dial.transport.as_ref(),
            &dial.server,
            dial.sport,
            dial.shadow_tls.as_ref(),
            dial.opts,
        )
        .await?;
        crate::runtime::outbound::vmess::dial_vmess_udp_over(
            stream,
            &dial.server,
            dial.sport,
            &dial.uuid,
            dial.security,
            dial.use_tls,
            dial.sni.as_deref(),
            dial.skip_cert_verify,
            dial.server_cert_fingerprint_sha256,
            &dial.alpn,
            dial.verify_name.as_deref(),
            dial.client_identity.as_ref(),
            dial.legacy,
            dial.ws,
            dial.ws_path.as_deref(),
            dial.ws_headers.as_deref(),
            &destination.0,
            destination.1,
        )
        .await?
    } else {
        crate::runtime::outbound::vmess::dial_vmess_udp(
            &dial.server,
            dial.sport,
            &dial.uuid,
            dial.security,
            dial.use_tls,
            dial.sni.as_deref(),
            dial.skip_cert_verify,
            dial.server_cert_fingerprint_sha256,
            &dial.alpn,
            dial.verify_name.as_deref(),
            dial.client_identity.as_ref(),
            dial.legacy,
            dial.ws,
            dial.ws_path.as_deref(),
            dial.ws_headers.as_deref(),
            &destination.0,
            destination.1,
            dial.opts,
        )
        .await?
    };
    drive_vmess_udp_tunnel(tunnel, destination, rx, replies).await
}

async fn drive_vmess_udp_tunnel(
    mut tunnel: AnyStream,
    destination: (String, u16),
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                if let Err(error) = tunnel.write_all(&payload).await {
                    if vmess_udp_failure_drops_tunnel(VmessUdpFailureStage::WriteDatagram, &error) {
                        return Err(error).context("write VMess UDP datagram");
                    }
                    debug!(%error, "VMess UDP datagram rejected locally");
                    continue;
                }
                if let Err(error) = tunnel.flush().await {
                    debug!(%error, "VMess UDP flush failed");
                    return Err(error).context("flush VMess UDP datagram");
                }
            }
            read = tunnel.read(&mut buf) => {
                let count = read.context("read VMess UDP datagram")?;
                if count == 0 {
                    return Err(anyhow::anyhow!("VMess UDP tunnel closed"));
                }
                replies
                    .send((destination.0.clone(), destination.1, buf[..count].to_vec()))
                    .await
                    .map_err(|_| anyhow::anyhow!("VMess UDP reply receiver closed"))?;
            }
        }
    }
}

async fn session_h2_connect_udp(
    reply_sink: UdpReplySink,
    config: crate::runtime::outbound::h2_connect::H2ConnectConfig,
    transport: Option<StreamUnderlying>,
    reuse_scope: String,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut destinations = HashMap::<(String, u16), mpsc::Sender<Vec<u8>>>::new();
    let mut flows = JoinSet::<((String, u16), Result<()>)>::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let key = (host.clone(), port);
                let existing = destinations.get(&key).cloned();
                let sender = match existing {
                    Some(sender) if !sender.is_closed() => sender,
                    _ => {
                        destinations.remove(&key);
                        if destinations.len() >= MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION {
                            break Err(anyhow::anyhow!(
                                "h2 CONNECT-UDP destination limit ({MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION}) reached"
                            ));
                        }
                        let (sender, flow_rx) = mpsc::channel(64);
                        let flow_key = key.clone();
                        let flow_config = config.clone();
                        let dial = H2ConnectUdpFlowDial {
                            transport: transport.clone(),
                            reuse_scope: reuse_scope.clone(),
                            opts,
                        };
                        let replies = flow_reply_tx.clone();
                        flows.spawn(async move {
                            let result = h2_connect_udp_flow(
                                &flow_config,
                                flow_key.0.as_str(),
                                flow_key.1,
                                dial,
                                flow_rx,
                                replies,
                            )
                            .await;
                            (flow_key, result)
                        });
                        destinations.insert(key.clone(), sender.clone());
                        sender
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("h2 CONNECT-UDP reply channel closed"));
                };
                if let Err(error) = reply_sink.send(&host, port, &payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "h2 CONNECT-UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "h2 CONNECT-UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("h2 CONNECT-UDP flow set stopped")),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    result
}

struct H2ConnectUdpFlowDial {
    transport: Option<StreamUnderlying>,
    reuse_scope: String,
    opts: DialOptions,
}

async fn h2_connect_udp_flow(
    config: &crate::runtime::outbound::h2_connect::H2ConnectConfig,
    host: &str,
    port: u16,
    dial: H2ConnectUdpFlowDial,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let tunnel = match dial.transport {
        Some(transport) => {
            let stream = transport.dial().await?;
            crate::runtime::outbound::h2_connect::dial_h2_connect_udp_over(
                config, stream, host, port,
            )
            .await?
        }
        None => {
            crate::runtime::outbound::h2_connect::dial_h2_connect_udp_scoped(
                config,
                host,
                port,
                &dial.reuse_scope,
                dial.opts,
            )
            .await?
        }
    };
    let (mut writer, mut reader) = tunnel.split();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                writer.send_datagram(&payload).await?;
            }
            payload = reader.recv_datagram() => {
                replies
                    .send((host.to_string(), port, payload?))
                    .await
                    .map_err(|_| anyhow::anyhow!("h2 CONNECT-UDP reply receiver closed"))?;
            }
        }
    }
}

async fn session_masque_connect_udp(
    reply_sink: UdpReplySink,
    config: crate::runtime::outbound::h3_connect::H3ConnectConfig,
    reuse_scope: String,
    mut underlying: Option<PolicyDatagram>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let policy_transport = underlying.is_some();
    let mut destinations = HashMap::<(String, u16), mpsc::Sender<Vec<u8>>>::new();
    let mut flows = JoinSet::<((String, u16), Result<()>)>::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let key = (host.clone(), port);
                let existing = destinations.get(&key).cloned();
                let sender = match existing {
                    Some(sender) if !sender.is_closed() => sender,
                    _ => {
                        destinations.remove(&key);
                        if destinations.len() >= MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION {
                            break Err(anyhow::anyhow!(
                                "MASQUE CONNECT-UDP destination limit ({MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION}) reached"
                            ));
                        }
                        let tunnel = if policy_transport {
                            crate::runtime::outbound::h3_connect::open_connect_udp_over_policy(
                                &config,
                                &reuse_scope,
                                &host,
                                port,
                                opts,
                                underlying.take(),
                            )
                            .await
                        } else {
                            crate::runtime::outbound::h3_connect::open_connect_udp(
                                &config,
                                &reuse_scope,
                                &host,
                                port,
                                opts,
                            )
                            .await
                        };
                        let tunnel = match tunnel {
                            Ok(tunnel) => tunnel,
                            Err(error) => break Err(error),
                        };
                        let (sender, flow_rx) = mpsc::channel(64);
                        let flow_key = key.clone();
                        let replies = flow_reply_tx.clone();
                        flows.spawn(async move {
                            let result = masque_connect_udp_flow(
                                tunnel,
                                flow_key.0.as_str(),
                                flow_key.1,
                                flow_rx,
                                replies,
                            )
                            .await;
                            (flow_key, result)
                        });
                        destinations.insert(key.clone(), sender.clone());
                        sender
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("MASQUE CONNECT-UDP reply channel closed"));
                };
                if let Err(error) = reply_sink.send(&host, port, &payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "MASQUE CONNECT-UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "MASQUE CONNECT-UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("MASQUE CONNECT-UDP flow set stopped")),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    result
}

async fn masque_connect_udp_flow(
    tunnel: crate::runtime::outbound::h3_connect::H3ConnectUdp,
    host: &str,
    port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let (writer, mut reader) = tunnel.split();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                writer.send_datagram(&payload)?;
            }
            payload = reader.recv_datagram() => {
                replies
                    .send((host.to_string(), port, payload?))
                    .await
                    .map_err(|_| anyhow::anyhow!("MASQUE CONNECT-UDP reply receiver closed"))?;
            }
        }
    }
}

async fn session_direct(
    reply_sink: UdpReplySink,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    opts: DialOptions,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<()> {
    let ipv4 = crate::runtime::outbound::bind_udp_socket(false, opts)?;
    let ipv6 = if opts.ipv6_enabled() {
        Some(crate::runtime::outbound::bind_udp_socket(true, opts)?)
    } else {
        None
    };
    let mut ipv4_buf = vec![0u8; 65535];
    let mut ipv6_buf = vec![0u8; 65535];
    let mut destinations = DirectAddressCache::default();
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let resolved = destinations
                    .resolve(resolver.as_deref(), &host, port, opts)
                    .await?;
                if resolved.is_empty() {
                    debug!(%host, port, "direct UDP destination resolution returned no addresses");
                    continue;
                }
                for destination in resolved.iter() {
                    let socket = if destination.is_ipv4() {
                        &ipv4
                    } else {
                        ipv6.as_ref().context("IPv6 UDP socket is unavailable")?
                    };
                    match socket.send_to(&payload, destination).await {
                        Ok(_) => break,
                        Err(error) => {
                            debug!(%destination, %error, "direct UDP candidate send failed");
                        }
                    }
                }
            }
            r = ipv4.recv_from(&mut ipv4_buf) => {
                let (n, src) = r?;
                reply_sink
                    .send(&src.ip().to_string(), src.port(), &ipv4_buf[..n])
                    .await?;
            }
            r = recv_optional_udp(ipv6.as_ref(), &mut ipv6_buf) => {
                let (n, src) = r?;
                reply_sink
                    .send(&src.ip().to_string(), src.port(), &ipv6_buf[..n])
                    .await?;
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn recv_optional_udp(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => Ok(socket.recv_from(buffer).await?),
        None => std::future::pending().await,
    }
}

/// Per-destination Shadowsocks UDP crypto, keyed once per session.
enum SsUdpCrypto {
    Ss2022(Box<Ss2022UdpSession>),
    Aead2017(SsAead2017Udp),
    Stream(SsStreamUdp),
    /// `none` method: plaintext `addr || payload` datagrams.
    Plaintext,
}

impl SsUdpCrypto {
    fn new(method: SsMethod, password: &str) -> Result<Self> {
        if method == SsMethod::None {
            return Ok(Self::Plaintext);
        }
        if method.is_2022() {
            Ok(Self::Ss2022(Box::new(Ss2022UdpSession::new(
                method, password,
            )?)))
        } else if method.is_stream() {
            Ok(Self::Stream(SsStreamUdp::new(method, password)?))
        } else {
            Ok(Self::Aead2017(SsAead2017Udp::new(method, password)))
        }
    }

    fn seal(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Ss2022(session) => session.seal(host, port, payload),
            Self::Aead2017(crypto) => crypto.seal(host, port, payload),
            Self::Stream(crypto) => crypto.seal(host, port, payload),
            Self::Plaintext => {
                let mut packet = encode_addr(host, port)?;
                packet.extend_from_slice(payload);
                Ok(packet)
            }
        }
    }

    fn open(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        match self {
            Self::Ss2022(session) => session.open(packet),
            Self::Aead2017(crypto) => crypto.open(packet),
            Self::Stream(crypto) => crypto.open(packet),
            Self::Plaintext => {
                let (host, port, used) = parse_addr(packet)?;
                Ok((host, port, packet[used..].to_vec()))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_ss(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    method: SsMethod,
    password: &str,
    underlying: Option<PolicyDatagram>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    if let Some(underlying) = underlying {
        return session_ss_over_policy(
            reply_sink,
            server,
            sport,
            method,
            password,
            underlying,
            rx,
            idle_timeout,
        )
        .await;
    }

    let destination = crate::runtime::outbound::resolve_addresses(server, sport, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable Shadowsocks UDP address for {server}:{sport}"))?;
    let sock = crate::runtime::outbound::bind_udp_socket(destination.is_ipv6(), opts)?;
    let mut crypto = SsUdpCrypto::new(method, password)?;
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                if let Err(e) = sock.send_to(&packet, destination).await {
                    debug!(error = %e, "ss udp send");
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, _) = r?;
                match crypto.open(&buf[..n]) {
                    Ok((h, p, data)) => {
                        reply_sink.send(&h, p, &data).await?;
                    }
                    Err(e) => debug!(error = %e, "ss udp open"),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // mirrors session_ss with its prepared transport
async fn session_ss_over_policy(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    method: SsMethod,
    password: &str,
    mut underlying: PolicyDatagram,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut crypto = SsUdpCrypto::new(method, password)?;
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                underlying
                    .send(server.to_string(), sport, packet)
                    .await?;
            }
            reply = underlying.recv() => {
                let (_host, _port, packet) = reply?;
                match crypto.open(&packet) {
                    Ok((host, port, data)) => {
                        reply_sink.send(&host, port, &data).await?;
                    }
                    Err(error) => debug!(error = %error, "ss udp underlying open"),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // per-destination session params
pub(crate) async fn session_socks5(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    user: Option<&str>,
    pass: Option<&str>,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    shadow_tls: Option<&ShadowTlsConfig>,
    control: Option<AnyStream>,
    datagram: Option<PolicyDatagram>,
    tailscale_session: Option<Arc<crate::runtime::outbound::tailscale::TailscaleSession>>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut control = match control {
        Some(control) => control,
        None => AnyStream::new(
            crate::runtime::outbound::tcp_connect(server, sport, opts)
                .await
                .context("socks5 UDP control connect")?,
        ),
    };
    if let Some(config) = shadow_tls {
        control = crate::runtime::outbound::shadow_tls::wrap(control, server, config, opts.timeout)
            .await
            .context("SOCKS5 UDP control over ShadowTLS")?;
    }
    if tls {
        control = crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
            control,
            server,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
        )
        .await
        .context("socks5-tls")?;
    }

    // greeting + auth
    if user.is_some() {
        control.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        control.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    control.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("socks5 bad ver");
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        control.write_all(&auth).await?;
        let mut ar = [0u8; 2];
        control.read_exact(&mut ar).await?;
        if ar[1] != 0x00 {
            bail!("socks5 auth failed");
        }
    } else if resp[1] != 0x00 {
        bail!("socks5 method rejected");
    }

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut hdr = [0u8; 4];
    control.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        bail!("socks5 udp associate failed");
    }
    let (bnd_host, bnd_port) = read_socks_addr_stream(&mut control, hdr[3]).await?;
    let udp_host = if bnd_host == "0.0.0.0" || bnd_host.is_empty() {
        server.to_string()
    } else {
        bnd_host
    };
    if let Some(datagram) = datagram {
        return session_socks5_over_policy(
            reply_sink,
            control,
            udp_host,
            bnd_port,
            datagram,
            rx,
            idle_timeout,
        )
        .await;
    }

    let udp_dst = crate::runtime::outbound::resolve_addresses(&udp_host, bnd_port, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable SOCKS5 UDP relay address for {udp_host}:{bnd_port}"))?;
    let sock = crate::runtime::outbound::bind_udp_socket(udp_dst.is_ipv6(), opts)?;
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 1];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((mut host, port, payload)) = msg else { break; };
                if let Some(session) = tailscale_session.as_ref()
                    && let Some(address) = session.resolve_target(&host).await?.into_iter().next()
                {
                    host = address;
                }
                let packet = encode_socks5_udp(&host, port, &payload);
                if let Err(e) = sock.send_to(&packet, &udp_dst).await {
                    debug!(error = %e, "socks5 udp send");
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, _) = r?;
                if let Ok((h, p, data)) = parse_socks5_udp(&buf[..n]) {
                    reply_sink.send(&h, p, data).await?;
                }
            }
            r = control.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    break;
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

async fn session_socks5_over_policy(
    reply_sink: UdpReplySink,
    mut control: AnyStream,
    udp_host: String,
    udp_port: u16,
    mut underlying: PolicyDatagram,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut control_buffer = [0u8; 1];
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                underlying
                    .send(
                        udp_host.clone(),
                        udp_port,
                        encode_socks5_udp(&host, port, &payload),
                    )
                    .await?;
            }
            reply = underlying.recv() => {
                let (_host, _port, packet) = reply?;
                match parse_socks5_udp(&packet) {
                    Ok((host, port, payload)) => {
                        reply_sink.send(&host, port, payload).await?;
                    }
                    Err(error) => debug!(error = %error, "socks5 UDP underlying decode"),
                }
            }
            result = control.read(&mut control_buffer) => {
                if matches!(result, Ok(0) | Err(_)) {
                    break;
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

/// Snell UDP-over-TCP session (v3+): one AEAD-framed TCP stream carries
/// `0x01 0x06 0x00` (UDP command) then a sequence of packet frames.
/// Request:  `0x01 forward | domain(len+host) | port | payload`
///           `0x01 forward | 0x00 0x04/0x06 | ip | port | payload`
/// Response: `0x04 | ipv4 | port | payload` | `0x06 | ipv6 | port | payload`
#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_snell(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    version: u8,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    if version == 5 {
        let quic_transport = match transport.as_ref() {
            None => Some(SnellV5QuicTransport::Direct),
            Some(transport) => match transport.datagram.as_ref() {
                Some(datagram) if datagram.udp_capable().await? => {
                    Some(SnellV5QuicTransport::Policy(Box::new(datagram.clone())))
                }
                Some(_) | None => None,
            },
        };
        return session_snell_v5_auto_quic_proxy(
            reply_sink,
            server,
            sport,
            psk,
            shadow_tls,
            transport,
            quic_transport,
            opts,
            rx,
            idle_timeout,
        )
        .await;
    }
    session_snell_udp_over_tcp(
        reply_sink,
        server,
        sport,
        psk,
        version,
        shadow_tls.as_ref(),
        transport,
        opts,
        rx,
        idle_timeout,
    )
    .await
}

#[derive(Clone)]
enum SnellV5DestinationMode {
    QuicProxy(mpsc::Sender<Vec<u8>>),
    UdpOverTcp,
}

#[derive(Clone)]
enum SnellV5QuicTransport {
    Direct,
    Policy(Box<DatagramUnderlying>),
}

/// Snell v5 chooses QUIC Proxy Mode when a destination's first datagram is a
/// QUIC Initial. One native UDP socket is required per destination because the
/// server keys its target mapping by the client's UDP source address. Other
/// traffic continues to share one lazily opened UDP-over-TCP tunnel.
#[allow(clippy::too_many_arguments)]
async fn session_snell_v5_auto_quic_proxy(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    shadow_tls: Option<ShadowTlsConfig>,
    stream_underlying: Option<StreamUnderlying>,
    quic_transport: Option<SnellV5QuicTransport>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut destinations = HashMap::<(String, u16), SnellV5DestinationMode>::new();
    let mut quic_proxy_flow_count = 0usize;
    let mut udp_over_tcp = None::<mpsc::Sender<UdpSessionPacket>>;
    let mut transports = JoinSet::<Result<()>>::new();
    let (transport_reply_tx, mut transport_reply_rx) = mpsc::channel(256);

    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                let key = (host.clone(), port);
                match destinations.get(&key).cloned() {
                    Some(SnellV5DestinationMode::QuicProxy(sender)) => {
                        sender
                            .send(payload)
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 QUIC proxy flow closed"))?;
                    }
                    Some(SnellV5DestinationMode::UdpOverTcp) => {
                        let sender = udp_over_tcp
                            .as_ref()
                            .context("snell v5 UDP-over-TCP transport is unavailable")?;
                        sender
                            .send((host, port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 UDP-over-TCP flow closed"))?;
                    }
                    None if quic_transport.is_some() && is_quic_initial(&payload) => {
                        if quic_proxy_flow_count >= MAX_SNELL_QPM_FLOWS_PER_SESSION {
                            bail!(
                                "Snell v5 QUIC proxy flow limit ({MAX_SNELL_QPM_FLOWS_PER_SESSION}) reached"
                            );
                        }
                        let (sender, flow_rx) = mpsc::channel(256);
                        transports.spawn(snell_v5_quic_proxy_flow(
                            server.to_string(),
                            sport,
                            psk.to_string(),
                            host.clone(),
                            port,
                            payload,
                            flow_rx,
                            transport_reply_tx.clone(),
                            quic_transport
                                .clone()
                                .context("Snell v5 QUIC transport disappeared")?,
                            opts,
                        ));
                        destinations.insert(key, SnellV5DestinationMode::QuicProxy(sender));
                        quic_proxy_flow_count += 1;
                    }
                    None => {
                        let sender = if let Some(sender) = udp_over_tcp.as_ref() {
                            sender.clone()
                        } else {
                            let (sender, transport_rx) = mpsc::channel(256);
                            let server = server.to_string();
                            let psk = psk.to_string();
                            let shadow_tls = shadow_tls.clone();
                            let transport_replies = transport_reply_tx.clone();
                            let stream_underlying = stream_underlying.clone();
                            transports.spawn(async move {
                                session_snell_udp_over_tcp(
                                    UdpReplySink::Channel(transport_replies),
                                    &server,
                                    sport,
                                    &psk,
                                    5,
                                    shadow_tls.as_ref(),
                                    stream_underlying,
                                    opts,
                                    transport_rx,
                                    idle_timeout,
                                )
                                .await
                            });
                            udp_over_tcp = Some(sender.clone());
                            sender
                        };
                        destinations.insert(key, SnellV5DestinationMode::UdpOverTcp);
                        sender
                            .send((host, port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 UDP-over-TCP flow closed"))?;
                    }
                }
            }
            reply = transport_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    bail!("snell v5 UDP transports stopped unexpectedly");
                };
                reply_sink.send(&host, port, &payload).await?;
            }
            completed = transports.join_next(), if !transports.is_empty() => {
                match completed {
                    Some(Ok(Ok(()))) => bail!("snell v5 UDP transport stopped unexpectedly"),
                    Some(Ok(Err(error))) => return Err(error),
                    Some(Err(error)) => bail!("snell v5 UDP transport task failed: {error}"),
                    None => bail!("snell v5 UDP transports stopped unexpectedly"),
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    transports.abort_all();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn snell_v5_quic_proxy_flow(
    server: String,
    sport: u16,
    psk: String,
    host: String,
    port: u16,
    first_payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
    transport: SnellV5QuicTransport,
    opts: DialOptions,
) -> Result<()> {
    match transport {
        SnellV5QuicTransport::Direct => {
            snell_v5_quic_proxy_flow_direct(
                &server,
                sport,
                &psk,
                &host,
                port,
                first_payload,
                rx,
                replies,
                opts,
            )
            .await
        }
        SnellV5QuicTransport::Policy(underlying) => {
            let mut datagram = underlying.dial().await?;
            let envelope = snell_v5_quic_proxy_wire(&psk, &host, port, &first_payload, false)?;
            datagram
                .send(server.clone(), sport, envelope)
                .await
                .context("send Snell QUIC proxy envelope through underlying-proxy")?;
            let mut established = false;
            loop {
                tokio::select! {
                    message = rx.recv() => {
                        let Some(payload) = message else { break; };
                        if !established {
                            datagram = underlying.dial().await?;
                        }
                        let payload = snell_v5_quic_proxy_wire(
                            &psk,
                            &host,
                            port,
                            &payload,
                            established,
                        )?;
                        datagram
                            .send(server.clone(), sport, payload)
                            .await
                            .context("send Snell QUIC proxy datagram through underlying-proxy")?;
                    }
                    received = datagram.recv() => {
                        let (_server, _server_port, payload) = received
                            .context("receive Snell QUIC proxy datagram through underlying-proxy")?;
                        established = true;
                        replies
                            .send((host.clone(), port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell QUIC proxy reply channel closed"))?;
                    }
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn snell_v5_quic_proxy_flow_direct(
    server: &str,
    sport: u16,
    psk: &str,
    host: &str,
    port: u16,
    first_payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
    opts: DialOptions,
) -> Result<()> {
    let destination = crate::runtime::outbound::resolve_addresses(server, sport, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable Snell QUIC proxy address for {server}:{sport}"))?;
    let mut socket = connect_snell_v5_quic_proxy_socket(destination, opts).await?;
    let envelope = snell_v5_quic_proxy_wire(psk, host, port, &first_payload, false)?;
    socket
        .send(&envelope)
        .await
        .context("send Snell QUIC proxy envelope")?;

    let mut buffer = vec![0u8; 65_535];
    let mut established = false;
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(payload) = message else { break; };
                if !established {
                    socket = connect_snell_v5_quic_proxy_socket(destination, opts).await?;
                }
                let payload = snell_v5_quic_proxy_wire(
                    psk,
                    host,
                    port,
                    &payload,
                    established,
                )?;
                socket
                    .send(&payload)
                    .await
                    .context("send Snell QUIC proxy datagram")?;
            }
            received = socket.recv(&mut buffer) => {
                let length = received.context("receive Snell QUIC proxy datagram")?;
                established = true;
                replies
                    .send((host.to_string(), port, buffer[..length].to_vec()))
                    .await
                    .map_err(|_| anyhow::anyhow!("snell QUIC proxy reply channel closed"))?;
            }
        }
    }
    Ok(())
}

async fn connect_snell_v5_quic_proxy_socket(
    destination: SocketAddr,
    opts: DialOptions,
) -> Result<UdpSocket> {
    let socket = crate::runtime::outbound::bind_udp_socket(destination.is_ipv6(), opts)
        .context("bind Snell QUIC proxy socket")?;
    socket
        .connect(destination)
        .await
        .with_context(|| format!("connect Snell QUIC proxy {destination}"))?;
    Ok(socket)
}

fn snell_v5_quic_proxy_wire(
    psk: &str,
    host: &str,
    port: u16,
    payload: &[u8],
    established: bool,
) -> Result<Vec<u8>> {
    if established {
        return Ok(payload.to_vec());
    }
    crate::runtime::outbound::snell::encode_quic_proxy_envelope(psk.as_bytes(), host, port, payload)
}

#[cfg(test)]
mod snell_v5_quic_proxy_tests {
    use super::snell_v5_quic_proxy_wire;

    #[test]
    fn unconfirmed_retries_remain_enveloped() {
        let payload = b"mock-quic-initial";
        let initial =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, false)
                .unwrap();
        let retry =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, false)
                .unwrap();
        let established =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, true)
                .unwrap();

        assert_ne!(initial, payload);
        assert_ne!(retry, payload);
        assert_eq!(established, payload);
    }
}

fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 5 || packet[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().unwrap());
    if version == 0 {
        return false;
    }
    let long_packet_type = (packet[0] >> 4) & 0x03;
    const QUIC_V2: u32 = 0x6b33_43cf;
    if version == QUIC_V2 {
        long_packet_type == 1
    } else {
        long_packet_type == 0
    }
}

#[allow(clippy::too_many_arguments)]
async fn session_snell_udp_over_tcp(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    version: u8,
    shadow_tls: Option<&ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    use crate::runtime::outbound::snell::{SnellConn, SnellLegacyConn};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let stream =
        dial_shadowable_stream(transport.as_ref(), server, sport, shadow_tls, opts).await?;
    // The UDP command must be the first encrypted payload. Sending a CONNECT
    // first makes the reference server enter TCP tunnel mode permanently.
    let snell_stream: AnyStream = if version >= 4 {
        let mut conn = SnellConn::new_for_udp(stream, psk.as_bytes())?;
        conn.write_udp_header().await?;
        AnyStream::new(conn)
    } else {
        let mut conn = SnellLegacyConn::new_for_udp(stream, psk.as_bytes(), version)?;
        conn.write_udp_header().await?;
        AnyStream::new(conn)
    };

    let (mut rd, mut wr) = tokio::io::split(snell_stream);
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let packet = encode_snell_udp(&host, port, &payload);
                if let Err(error) = wr.write_all(&packet).await {
                    debug!(error = %error, "snell udp write");
                    break;
                }
            }
            result = rd.read(&mut buf) => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some((host, port, payload)) = parse_snell_udp_reply(&buf[..n]) {
                            reply_sink.send(&host, port, &payload).await?;
                        }
                    }
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

/// Encode one Snell UDP request datagram.
fn encode_snell_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    out.push(0x01); // forward
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x00);
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x00);
        out.push(0x06);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse a Snell UDP response datagram (IPv4/IPv6 addresses only, as sent by
/// the server).
fn parse_snell_udp_reply(packet: &[u8]) -> Option<(String, u16, Vec<u8>)> {
    match packet.first()? {
        0x04 => {
            if packet.len() < 1 + 4 + 2 {
                return None;
            }
            let ip = std::net::Ipv4Addr::new(packet[1], packet[2], packet[3], packet[4]);
            let port = u16::from_be_bytes([packet[5], packet[6]]);
            Some((ip.to_string(), port, packet[7..].to_vec()))
        }
        0x06 => {
            if packet.len() < 1 + 16 + 2 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[17], packet[18]]);
            Some((ip.to_string(), port, packet[19..].to_vec()))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_trojan(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    transport: Option<AnyStream>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = match transport {
        Some(transport) => {
            crate::runtime::outbound::trojan::open_udp_tunnel_over(
                transport,
                server,
                sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
                ws,
                ws_path,
                ws_headers,
            )
            .await?
        }
        None => {
            crate::runtime::outbound::trojan::open_udp_tunnel(
                server,
                sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
                ws,
                ws_path,
                ws_headers,
                opts,
            )
            .await?
        }
    };
    let (mut rd, mut wr) = tokio::io::split(stream);

    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = crate::runtime::outbound::trojan::write_udp_packet(
                    &mut wr, &host, port, &payload
                ).await {
                    debug!(error = %e, "trojan udp write");
                    break;
                }
            }
            r = crate::runtime::outbound::trojan::read_udp_packet(&mut rd) => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send(&h, p, &data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "trojan udp read");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

async fn session_hy2(
    reply_sink: UdpReplySink,
    cfg: Hy2Config,
    underlying: Option<PolicyDatagram>,
    reuse_scope: String,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut conn = match underlying {
        Some(underlying) => {
            Hy2UdpLease::connect_over_policy(&cfg, opts, &reuse_scope, underlying).await?
        }
        None => Hy2UdpLease::connect(&cfg, opts, &reuse_scope).await?,
    };
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send(&host, port, &payload).await {
                    debug!(error = ?e, "hy2 udp send");
                    break;
                }
            }
            r = conn.recv() => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send(&h, p, &data).await?;
                    }
                    Err(e) => {
                        debug!(error = ?e, "hy2 udp recv");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    conn.release();
    Ok(())
}

async fn session_tuic(
    reply_sink: UdpReplySink,
    cfg: TuicConfig,
    underlying: Option<PolicyDatagram>,
    reuse_scope: String,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut conn = match underlying {
        Some(underlying) => {
            TuicUdpLease::connect_over_policy(&cfg, opts, &reuse_scope, underlying).await?
        }
        None => TuicUdpLease::connect(&cfg, opts, &reuse_scope).await?,
    };
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send(&host, port, &payload).await {
                    debug!(error = %e, "tuic udp send");
                }
            }
            r = conn.recv() => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send(&h, p, &data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "tuic udp recv");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() { break; }
            }
        }
    }
    conn.release();
    Ok(())
}

#[allow(clippy::too_many_arguments)] // session parameters include optional chained transport
async fn session_snell_v6(
    reply_sink: UdpReplySink,
    client: crate::runtime::outbound::snell::v6::client::SnellV6Client,
    server: &str,
    port: u16,
    transport: Option<AnyStream>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = match transport {
        Some(stream) => stream,
        None => {
            let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
                .await
                .with_context(|| format!("snell v6 udp connect {server}:{port}"))?;
            AnyStream::new(tcp)
        }
    };
    let conn = client.dial_udp(stream).await?;
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send_packet(&host, port, &payload).await {
                    debug!(error = %e, "snell v6 udp send");
                }
            }
            r = conn.recv_packet() => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send(&h, p, &data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "snell v6 udp recv");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if rx.is_empty() {
                    break;
                }
            }
        }
    }
    Ok(())
}

// --- framing helpers ---

fn parse_socks5_udp(packet: &[u8]) -> Result<(String, u16, &[u8])> {
    if packet.len() < 4 {
        bail!("socks5 udp short");
    }
    if packet[2] != 0 {
        bail!("socks5 udp frag not supported");
    }
    let atyp = packet[3];
    let (host, port, rest) = parse_socks_addr_at(&packet[4..], atyp)?;
    Ok((host, port, rest))
}

fn encode_socks5_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    out.extend_from_slice(&encode_socks_addr(host, port).unwrap_or_else(|_| {
        let mut v = vec![0x03, host.len() as u8];
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v
    }));
    out.extend_from_slice(payload);
    out
}

fn encode_socks_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn parse_socks_addr_at(buf: &[u8], atyp: u8) -> Result<(String, u16, &[u8])> {
    match atyp {
        0x01 => {
            if buf.len() < 6 {
                bail!("ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((host, port, &buf[6..]))
        }
        0x03 => {
            if buf.is_empty() {
                bail!("domain short");
            }
            let len = buf[0] as usize;
            if buf.len() < 1 + len + 2 {
                bail!("domain short");
            }
            let host = String::from_utf8_lossy(&buf[1..1 + len]).into_owned();
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            Ok((host, port, &buf[3 + len..]))
        }
        0x04 => {
            if buf.len() < 18 {
                bail!("ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[..16]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((host, port, &buf[18..]))
        }
        _ => bail!("bad atyp {atyp}"),
    }
}

async fn read_socks_addr_stream(stream: &mut AnyStream, atyp: u8) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("bad atyp"),
    }
}

#[cfg(test)]
mod tests;
