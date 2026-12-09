//! Hysteria2 TCP client over QUIC + HTTP/3 auth.
//!
//! Protocol: https://v2.hysteria.network/docs/developers/Protocol/
//!
//! Flow:
//! 1. QUIC connect (UDP) with ALPN `h3`
//! 2. HTTP/3 `POST https://hysteria/auth` with `Hysteria-Auth`
//! 3. Expect status **233**
//! 4. For each TCP dial: open bi stream, send TCPRequest (`0x401` + `host:port`),
//!    read TCPResponse, then relay.
//!
//! Port hopping: when configured, pick a random port in the range for the
//! initial QUIC dial. Salamander (`salamander-password`) and Gecko
//! (`gecko-password`) obfuscation are supported.

use crate::port_hopping::{PortHoppingConfig, PortHoppingSchedule, PortHoppingUdp};
use crate::quinn_datagram::PolicyUdpSocket;
use crate::resolver::Resolver;
use crate::session::{PoolTelemetry, SessionCache, SessionCell};
use crate::udp_fragment::{self, Defragmenter, Fragment};
use anyhow::{Context, Result, bail};
use bytes::BufMut;
use h3_quinn;
use http::{Method, Request};
#[cfg(test)]
use obfs_udp::SALAMANDER_OVERHEAD;
use obfs_udp::{ObfsUdp, obfs_mtu_overhead};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use rand::RngExt;
use spike_transport::{
    AnyStream, DialOptions, EcnMode, InterfaceBinding, IpVersion, PolicyDatagram,
    TlsClientIdentity, bind_udp_socket_std, cached_tls_config_alpn_with_identity, resolve_sni,
};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::debug;

#[path = "hysteria2/obfs_udp.rs"]
pub(crate) mod obfs_udp;

const FRAME_TCP_REQUEST: u64 = 0x401;
const AUTH_STATUS_OK: u16 = 233;
const MAX_CACHED_SESSIONS: usize = 128;
const POLICY_QUIC_MTU: u16 = 1200;
const UDP_REPLY_QUEUE_CAPACITY: usize = 64;
const HY2_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const HY2_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
const HY2_SEND_WINDOW: u64 = 32 * 1024 * 1024;
const DEFAULT_MTUD_UPPER_BOUND: u16 = 1452;

/// Dial options specific to Hysteria2.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hy2Config {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: Vec<String>,
    pub client_identity: Option<Arc<TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    /// Inclusive range for port hopping, e.g. `(28000, 29000)`.
    pub port_hopping: Option<PortHoppingConfig>,
    /// Salamander obfuscation PSK (`salamander-password=`).
    pub salamander: Option<String>,
    /// Gecko long-header fragmentation PSK (`gecko-password=`); implies Salamander.
    pub gecko: Option<String>,
    /// Client download bandwidth hint (bits/s) → Hysteria-CC-RX (bytes/s).
    pub download_bandwidth_bps: Option<u64>,
    /// Client upload bandwidth (bits/s) → local Brutal congestion controller.
    pub upload_bandwidth_bps: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Hy2SessionKey {
    scope: String,
    config: Hy2Config,
    ipv6: bool,
    ip_version: IpVersion,
    interface: Option<InterfaceBinding>,
    ecn: EcnMode,
    policy_transport: bool,
    handshake_timeout: Option<Duration>,
}

struct Hy2Session {
    conn: Connection,
    _endpoint: Endpoint,
    _auth: H3AuthGuard,
    #[cfg(test)]
    brutal_control: Option<crate::brutal::BrutalControl>,
}

enum Hy2TcpOpen {
    Connected(AnyStream),
    Rejected(String),
}

/// Hysteria2 client owner with independent TCP and UDP session caches.
pub struct Hy2Client {
    sessions: SessionCache<Hy2SessionKey, Hy2Session>,
    udp_sessions: Arc<SessionCache<Hy2SessionKey, Hy2UdpSession>>,
    resolver: Resolver,
}

#[derive(Debug, thiserror::Error)]
#[error("hysteria2 TCP target dial rejected: {message}")]
pub struct TargetRejected {
    pub message: String,
}

impl Hy2Client {
    pub fn new(
        tcp_metrics: &'static PoolTelemetry,
        udp_metrics: &'static PoolTelemetry,
        resolver: Resolver,
    ) -> Self {
        Self {
            sessions: SessionCache::new(MAX_CACHED_SESSIONS, tcp_metrics),
            udp_sessions: Arc::new(SessionCache::new(MAX_CACHED_SESSIONS, udp_metrics)),
            resolver,
        }
    }

    /// Drop cached sessions whose runtime scope starts with `prefix`.
    pub fn clear_session_scopes(&self, prefix: &str) {
        self.sessions.retain(|key| !key.scope.starts_with(prefix));
        self.udp_sessions
            .retain(|key| !key.scope.starts_with(prefix));
    }
}

fn session_key(
    cfg: &Hy2Config,
    dial_opts: DialOptions,
    scope: &str,
    policy_transport: bool,
) -> Hy2SessionKey {
    Hy2SessionKey {
        scope: scope.to_string(),
        config: cfg.clone(),
        ipv6: dial_opts.ipv6,
        ip_version: dial_opts.ip_version,
        interface: dial_opts.interface,
        ecn: dial_opts.ecn,
        handshake_timeout: dial_opts.quic_handshake_timeout,
        policy_transport,
    }
}

impl Hy2Client {
    /// Open a TCP tunnel to `target_host:target_port` via Hysteria2.
    pub async fn dial_tcp(
        &self,
        cfg: &Hy2Config,
        target_host: &str,
        target_port: u16,
        dial_opts: DialOptions,
        scope: &str,
        datagram: Option<PolicyDatagram>,
    ) -> Result<AnyStream> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let key = session_key(cfg, dial_opts, scope, datagram.is_some());
        let cache = &self.sessions;
        let mut datagram = datagram;
        if let Some((cell, session)) = cache.get(&key) {
            if session.conn.close_reason().is_some() {
                cache.remove_if(&key, &cell);
            } else {
                // A restarted server may silently discard packets for an old QUIC
                // connection until its idle timeout expires. Give a reused session
                // a bounded slice of the configured dial budget (at most half and
                // capped at two seconds), then rebuild it once so one stale cache
                // entry cannot consume the entire caller deadline.
                let remaining =
                    remaining_budget(deadline, "hysteria2 TCP dial", dial_opts.timeout)?;
                let retry_timeout = (dial_opts.timeout / 2)
                    .min(std::time::Duration::from_secs(2))
                    .max(std::time::Duration::from_millis(1))
                    .min(remaining);
                match tokio::time::timeout(
                    retry_timeout,
                    open_tcp_stream(session, target_host, target_port),
                )
                .await
                {
                    Ok(Ok(Hy2TcpOpen::Connected(stream))) => return Ok(stream),
                    Ok(Ok(Hy2TcpOpen::Rejected(message))) => {
                        return Err(TargetRejected { message }.into());
                    }
                    Ok(Err(error)) => {
                        debug!(%error, "hysteria2 cached session failed; rebuilding");
                    }
                    Err(_) => {
                        debug!(
                            timeout_ms = retry_timeout.as_millis(),
                            "hysteria2 cached session timed out; rebuilding"
                        );
                    }
                }
                cache.remove_if(&key, &cell);
            }
        }

        let config = cfg.clone();
        let resolver = Arc::clone(&self.resolver);
        let init_budget = remaining_budget(deadline, "hysteria2 connect", dial_opts.timeout)?;
        let (cell, session) = tokio::time::timeout(
            init_budget,
            cache.get_or_try_init(key.clone(), || async move {
                connect_session(&config, dial_opts, datagram.take(), &resolver, deadline)
                    .await
                    .map(Arc::new)
            }),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "hysteria2 connect timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })??;

        let stream_budget =
            remaining_budget(deadline, "hysteria2 TCP stream open", dial_opts.timeout)?;
        match tokio::time::timeout(
            stream_budget,
            open_tcp_stream(session, target_host, target_port),
        )
        .await
        {
            Ok(Ok(Hy2TcpOpen::Connected(stream))) => Ok(stream),
            Ok(Ok(Hy2TcpOpen::Rejected(message))) => Err(TargetRejected { message }.into()),
            Ok(Err(error)) => {
                cache.remove_if(&key, &cell);
                Err(error)
            }
            Err(_) => {
                cache.remove_if(&key, &cell);
                Err(anyhow::anyhow!(
                    "hysteria2 TCP stream open timed out after {} ms",
                    dial_opts.timeout.as_millis()
                ))
            }
        }
    }
}

fn remaining_budget(
    deadline: tokio::time::Instant,
    step: &str,
    total: std::time::Duration,
) -> Result<std::time::Duration> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        bail!("{step} timed out after {} ms", total.as_millis());
    }
    Ok(remaining)
}

fn format_host_port(host: &str, port: u16) -> String {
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

async fn open_tcp_stream(
    session: Arc<Hy2Session>,
    target_host: &str,
    target_port: u16,
) -> Result<Hy2TcpOpen> {
    // Open proxy stream on the shared authenticated connection.
    let (mut send, mut recv) = session.conn.open_bi().await.context("hysteria2 open_bi")?;

    let addr_str = format_host_port(target_host, target_port);
    let req = encode_tcp_request(&addr_str);
    send.write_all(&req)
        .await
        .context("hysteria2 write TCPRequest")?;

    // Read TCPResponse
    let (ok, msg) = read_tcp_response(&mut recv)
        .await
        .context("hysteria2 read TCPResponse")?;
    if !ok {
        return Ok(Hy2TcpOpen::Rejected(msg));
    }

    Ok(Hy2TcpOpen::Connected(AnyStream::new(Hy2Stream {
        send,
        recv,
        _session: session,
    })))
}

async fn connect_session(
    cfg: &Hy2Config,
    dial_opts: DialOptions,
    datagram: Option<PolicyDatagram>,
    resolver: &Resolver,
    deadline: tokio::time::Instant,
) -> Result<Hy2Session> {
    let hopping = cfg
        .port_hopping
        .as_ref()
        .map(PortHoppingConfig::paused_schedule);
    let port = hopping
        .as_ref()
        .map(PortHoppingSchedule::current_port)
        .unwrap_or(cfg.port);
    let (server_name, disable_sni) = resolve_sni(&cfg.server, cfg.sni.as_deref());
    let policy_transport = datagram.is_some();

    // A policy-backed datagram resolves the outer endpoint remotely. Use a
    // documentation-only peer identity for domain names so the outer leaf's
    // ip-version cannot leak a redundant local lookup.
    let addr = if policy_transport {
        policy_peer(&cfg.server, port)
    } else {
        let budget = remaining_budget(deadline, "hysteria2 resolve", dial_opts.timeout)?;
        tokio::time::timeout(
            budget,
            resolve_udp_addr(resolver, &cfg.server, port, dial_opts),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "hysteria2 resolve timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })??
    };
    debug!(%addr, sni = %server_name, "hysteria2 quic dial");

    let socket = datagram.map(|datagram| {
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
        socket
    });
    let mut endpoint = make_endpoint(
        cfg.salamander.as_deref(),
        cfg.gecko.as_deref(),
        socket,
        addr,
        hopping.clone(),
        dial_opts,
    )?;
    let obfs_overhead = obfs_mtu_overhead(cfg.salamander.as_deref(), cfg.gecko.as_deref());
    let (client_cfg, brutal_control) = make_client_config(
        cfg.skip_cert_verify,
        cfg.server_cert_fingerprint_sha256,
        &cfg.alpn,
        cfg.upload_bandwidth_bps,
        disable_sni,
        cfg.server_cert_verify_name.as_deref(),
        cfg.client_identity.as_deref(),
        policy_transport,
        obfs_overhead,
        dial_opts.quic_handshake_timeout,
    )?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(addr, server_name)
        .with_context(|| format!("hysteria2 connect setup {addr}"))?;
    let handshake_budget =
        remaining_budget(deadline, "hysteria2 quic handshake", dial_opts.timeout)?;
    let conn = tokio::time::timeout(handshake_budget, connecting)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "hysteria2 quic handshake {addr} timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })?
        .with_context(|| format!("hysteria2 quic handshake {addr}"))?;

    // HTTP/3 auth on this connection
    let auth_budget = remaining_budget(deadline, "hysteria2 auth", dial_opts.timeout)?;
    let auth = tokio::time::timeout(
        auth_budget,
        auth_h3(&conn, &cfg.password, cfg.download_bandwidth_bps),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "hysteria2 auth timed out after {} ms",
            dial_opts.timeout.as_millis()
        )
    })??;
    if let Some(control) = &brutal_control {
        apply_server_cc_rx(control, auth.info.server_cc_rx);
    }
    if let Some(schedule) = &hopping {
        schedule.activate();
    }

    Ok(Hy2Session {
        conn,
        _endpoint: endpoint,
        _auth: auth,
        #[cfg(test)]
        brutal_control,
    })
}

/// Long-lived Hysteria2 QUIC connection for multiplexed UDP sessions.
pub struct Hy2UdpConn {
    session: Arc<Hy2UdpSession>,
    reply_tx: mpsc::Sender<Hy2UdpPacket>,
    reply_rx: mpsc::Receiver<Hy2UdpPacket>,
    session_id: Option<u32>,
    next_pkt: u16,
}

type Hy2UdpPacket = (String, u16, Vec<u8>);

struct Hy2UdpSession {
    conn: Connection,
    _endpoint: Endpoint,
    _auth: H3AuthGuard,
    #[cfg(test)]
    brutal_control: Option<crate::brutal::BrutalControl>,
    router: Arc<Hy2UdpRouter>,
    reader: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Hy2UdpRouter {
    routes: std::sync::Mutex<std::collections::HashMap<u32, mpsc::Sender<Hy2UdpPacket>>>,
}

pub struct Hy2UdpLease {
    conn: Option<Hy2UdpConn>,
    key: Option<Hy2SessionKey>,
    cell: Option<SessionCell<Hy2UdpSession>>,
    cache: Weak<SessionCache<Hy2SessionKey, Hy2UdpSession>>,
    failed: bool,
}

impl Hy2Client {
    /// Lease a pooled UDP association, resolving only when a new session is needed.
    pub async fn lease_udp(
        &self,
        cfg: &Hy2Config,
        dial_opts: DialOptions,
        scope: &str,
        mut datagram: Option<PolicyDatagram>,
    ) -> Result<Hy2UdpLease> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let key = session_key(cfg, dial_opts, scope, datagram.is_some());
        let cache = Arc::clone(&self.udp_sessions);
        let resolver = Arc::clone(&self.resolver);
        let cached = cache.get(&key);
        let (cell, session) = match cached {
            Some((cell, session)) if session.is_reusable() => (cell, session),
            maybe_stale => {
                if let Some((cell, _)) = maybe_stale {
                    cache.remove_if(&key, &cell);
                }
                let config = cfg.clone();
                let budget =
                    remaining_budget(deadline, "hysteria2-udp connect", dial_opts.timeout)?;
                tokio::time::timeout(
                    budget,
                    cache.get_or_try_init(key.clone(), || async move {
                        Hy2UdpSession::connect(
                            &config,
                            dial_opts,
                            datagram.take(),
                            &resolver,
                            deadline,
                        )
                        .await
                        .map(Arc::new)
                    }),
                )
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "hysteria2-udp connect timed out after {} ms",
                        dial_opts.timeout.as_millis()
                    )
                })??
            }
        };
        Ok(Hy2UdpLease {
            conn: Some(Hy2UdpConn::new(session)),
            key: Some(key),
            cell: Some(cell),
            cache: Arc::downgrade(&cache),
            failed: false,
        })
    }

    /// Open an unpooled native UDP association for the one-shot relay path.
    pub async fn connect_udp(&self, cfg: &Hy2Config, dial_opts: DialOptions) -> Result<Hy2UdpConn> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let session =
            Arc::new(Hy2UdpSession::connect(cfg, dial_opts, None, &self.resolver, deadline).await?);
        Ok(Hy2UdpConn::new(session))
    }
}

impl Hy2UdpLease {
    pub async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let result = self
            .conn
            .as_mut()
            .expect("Hysteria2 UDP lease was already released")
            .send(host, port, payload)
            .await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub async fn recv(&mut self) -> Result<(String, u16, Vec<u8>)> {
        let result = self
            .conn
            .as_mut()
            .expect("Hysteria2 UDP lease was already released")
            .recv()
            .await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let reusable = !self.failed && conn.release_reusable();
        if !reusable
            && let (Some(key), Some(cell)) = (self.key.take(), self.cell.take())
            && let Some(cache) = self.cache.upgrade()
        {
            cache.remove_if(&key, &cell);
        }
    }
}

impl Drop for Hy2UdpLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

impl Hy2UdpConn {
    fn new(session: Arc<Hy2UdpSession>) -> Self {
        let (reply_tx, reply_rx) = mpsc::channel(UDP_REPLY_QUEUE_CAPACITY);
        Self {
            session,
            reply_tx,
            reply_rx,
            session_id: None,
            next_pkt: 1,
        }
    }

    fn release_reusable(self) -> bool {
        let session = Arc::clone(&self.session);
        drop(self);
        session.is_reusable()
    }

    pub async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let sid = match self.session_id {
            Some(session_id) => session_id,
            None => {
                let session_id = self.session.register_flow(self.reply_tx.clone());
                self.session_id = Some(session_id);
                session_id
            }
        };
        let pkt_id = self.next_pkt;
        self.next_pkt = self.next_pkt.wrapping_add(1);
        self.session
            .send_udp_payload(sid, pkt_id, host, port, payload)
    }

    pub async fn recv(&mut self) -> Result<Hy2UdpPacket> {
        self.reply_rx
            .recv()
            .await
            .context("hysteria2-udp connection closed")
    }
}

impl Drop for Hy2UdpConn {
    fn drop(&mut self) {
        if let Some(session_id) = self.session_id.take() {
            self.session.unregister_flow(session_id);
        }
    }
}

impl Hy2UdpSession {
    fn register_flow(&self, reply_tx: tokio::sync::mpsc::Sender<Hy2UdpPacket>) -> u32 {
        self.router.register(reply_tx)
    }

    fn unregister_flow(&self, session_id: u32) {
        self.router.unregister(session_id);
    }

    fn send_udp_payload(
        &self,
        sid: u32,
        pkt_id: u16,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<()> {
        let max = self
            .conn
            .max_datagram_size()
            .context("hysteria2-udp peer does not accept datagrams")?;
        for datagram in hy2_udp_datagrams(sid, pkt_id, host, port, payload, max)? {
            self.conn
                .send_datagram(bytes::Bytes::from(datagram))
                .map_err(|e| anyhow::anyhow!("hysteria2-udp send_datagram: {e}"))?;
        }
        Ok(())
    }
    async fn connect(
        cfg: &Hy2Config,
        dial_opts: DialOptions,
        datagram: Option<PolicyDatagram>,
        resolver: &Resolver,
        deadline: tokio::time::Instant,
    ) -> Result<Self> {
        let hopping = cfg
            .port_hopping
            .as_ref()
            .map(PortHoppingConfig::paused_schedule);
        let port = hopping
            .as_ref()
            .map(PortHoppingSchedule::current_port)
            .unwrap_or(cfg.port);
        let (server_name, disable_sni) = resolve_sni(&cfg.server, cfg.sni.as_deref());
        let policy_transport = datagram.is_some();
        let addr = if policy_transport {
            policy_peer(&cfg.server, port)
        } else {
            let budget = remaining_budget(deadline, "hysteria2-udp resolve", dial_opts.timeout)?;
            tokio::time::timeout(
                budget,
                resolve_udp_addr(resolver, &cfg.server, port, dial_opts),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "hysteria2-udp resolve timed out after {} ms",
                    dial_opts.timeout.as_millis()
                )
            })??
        };
        let socket = datagram.map(|datagram| {
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
            socket
        });
        let mut endpoint = make_endpoint(
            cfg.salamander.as_deref(),
            cfg.gecko.as_deref(),
            socket,
            addr,
            hopping.clone(),
            dial_opts,
        )?;
        let obfs_overhead = obfs_mtu_overhead(cfg.salamander.as_deref(), cfg.gecko.as_deref());
        let (client_cfg, brutal_control) = make_client_config(
            cfg.skip_cert_verify,
            cfg.server_cert_fingerprint_sha256,
            &cfg.alpn,
            cfg.upload_bandwidth_bps,
            disable_sni,
            cfg.server_cert_verify_name.as_deref(),
            cfg.client_identity.as_deref(),
            policy_transport,
            obfs_overhead,
            dial_opts.quic_handshake_timeout,
        )?;
        endpoint.set_default_client_config(client_cfg);
        let connecting = endpoint
            .connect(addr, server_name)
            .with_context(|| format!("hysteria2-udp connect setup {addr}"))?;
        let handshake_budget =
            remaining_budget(deadline, "hysteria2-udp quic handshake", dial_opts.timeout)?;
        let conn = tokio::time::timeout(handshake_budget, connecting)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "hysteria2-udp quic handshake {addr} timed out after {} ms",
                    dial_opts.timeout.as_millis()
                )
            })?
            .with_context(|| format!("hysteria2-udp quic handshake {addr}"))?;
        let auth_budget = remaining_budget(deadline, "hysteria2-udp auth", dial_opts.timeout)?;
        let auth = tokio::time::timeout(
            auth_budget,
            auth_h3(&conn, &cfg.password, cfg.download_bandwidth_bps),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "hysteria2-udp auth timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })??;
        if let Some(control) = &brutal_control {
            apply_server_cc_rx(control, auth.info.server_cc_rx);
        }
        if auth.info.udp_enabled == Some(false) {
            bail!("hysteria2 server disabled UDP relay (Hysteria-UDP: false)");
        }
        if let Some(schedule) = &hopping {
            schedule.activate();
        }
        let router = Arc::new(Hy2UdpRouter::default());
        let reader_conn = conn.clone();
        let reader_router = Arc::clone(&router);
        let reader = spike_transport::tasks::spawn(async move {
            let mut defragmenter = Defragmenter::default();
            loop {
                let reply = match reader_conn.read_datagram().await {
                    Ok(reply) => reply,
                    Err(error) => {
                        debug!(%error, "hysteria2 UDP session reader stopped");
                        break;
                    }
                };
                let fragment = parse_hy2_udp_message(&reply);
                let session_id = fragment.as_ref().map_or(0, |fragment| fragment.session);
                match fragment.and_then(|fragment| defragmenter.push(fragment)) {
                    Ok(None) => {}
                    Ok(Some(((host, port), payload))) => {
                        if !reader_router.dispatch(session_id, (host, port, payload)) {
                            debug!(
                                session_id,
                                "hysteria2 ignored stale or backpressured UDP reply"
                            );
                        }
                    }
                    Err(error) => {
                        debug!(%error, "hysteria2 ignored malformed UDP reply");
                    }
                }
            }
            reader_router.clear();
        });
        Ok(Self {
            conn,
            _endpoint: endpoint,
            _auth: auth,
            #[cfg(test)]
            brutal_control,
            router,
            reader,
        })
    }

    fn is_reusable(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Hy2UdpRouter {
    fn register(&self, sender: mpsc::Sender<Hy2UdpPacket>) -> u32 {
        let mut routes = self.routes.lock().unwrap();
        loop {
            let session_id: u32 = rand::rng().random();
            if session_id == 0 {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(session_id) {
                entry.insert(sender);
                return session_id;
            }
        }
    }

    fn unregister(&self, session_id: u32) {
        self.routes.lock().unwrap().remove(&session_id);
    }

    fn dispatch(&self, session_id: u32, packet: Hy2UdpPacket) -> bool {
        let sender = self.routes.lock().unwrap().get(&session_id).cloned();
        sender.is_some_and(|sender| sender.try_send(packet).is_ok())
    }

    fn clear(&self) {
        self.routes.lock().unwrap().clear();
    }
}

/// Encodes one UDP packet, splitting the payload when it does not fit in a
/// single datagram of `max` bytes. Every fragment repeats the full header.
fn hy2_udp_datagrams(
    session_id: u32,
    pkt_id: u16,
    host: &str,
    port: u16,
    payload: &[u8],
    max: usize,
) -> Result<Vec<Vec<u8>>> {
    let addr = format_host_port(host, port);
    let mut header = Vec::with_capacity(16 + addr.len());
    header.extend_from_slice(&session_id.to_be_bytes());
    header.extend_from_slice(&pkt_id.to_be_bytes());
    header.extend_from_slice(&[0, 1]);
    put_varint(&mut header, addr.len() as u64);
    header.extend_from_slice(addr.as_bytes());
    let room = max.saturating_sub(header.len());
    let chunks = udp_fragment::split(payload, room, room).with_context(|| {
        format!(
            "hysteria2-udp payload of {} bytes does not fit {max}-byte datagrams",
            payload.len()
        )
    })?;
    let total = chunks.len() as u8;
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(id, chunk)| {
            let mut msg = Vec::with_capacity(header.len() + chunk.len());
            msg.extend_from_slice(&header);
            msg[6] = id as u8;
            msg[7] = total;
            msg.extend_from_slice(chunk);
            msg
        })
        .collect())
}

/// Wire layout: `SESSION_ID(4) + PKT_ID(2) + FRAG_ID + FRAG_COUNT + ADDR + PAYLOAD`.
fn parse_hy2_udp_message(reply: &[u8]) -> Result<Fragment<'_, (String, u16)>> {
    if reply.len() < 8 {
        bail!("hysteria2-udp reply too short");
    }
    let session_id = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let packet = u16::from_be_bytes([reply[4], reply[5]]);
    let (id, total) = (reply[6], reply[7]);
    let mut off = 8;
    let (addr_len, n) = decode_varint_at(reply, off)?;
    off += n;
    if off + addr_len as usize > reply.len() {
        bail!("hysteria2-udp reply address truncated");
    }
    let addr = std::str::from_utf8(&reply[off..off + addr_len as usize])
        .context("hysteria2-udp addr utf8")?;
    off += addr_len as usize;
    let (host, port) = parse_host_port(addr)?;
    Ok(Fragment {
        session: session_id,
        packet,
        id,
        total,
        address: Some((host, port)),
        payload: &reply[off..],
    })
}

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    if let Some((h, p)) = s.rsplit_once(':') {
        // handle [ipv6]:port
        let host = h.trim_start_matches('[').trim_end_matches(']').to_string();
        let port: u16 = p.parse().context("hysteria2-udp port")?;
        Ok((host, port))
    } else {
        bail!("hysteria2-udp bad addr `{s}`");
    }
}

fn decode_varint_at(buf: &[u8], off: usize) -> Result<(u64, usize)> {
    if off >= buf.len() {
        bail!("varint eof");
    }
    let b = buf[off];
    let tag = b >> 6;
    match tag {
        0 => Ok((u64::from(b & 0x3f), 1)),
        1 => {
            if off + 2 > buf.len() {
                bail!("varint short");
            }
            Ok(((u64::from(b & 0x3f) << 8) | u64::from(buf[off + 1]), 2))
        }
        2 => {
            if off + 4 > buf.len() {
                bail!("varint short");
            }
            Ok((
                (u64::from(b & 0x3f) << 24)
                    | (u64::from(buf[off + 1]) << 16)
                    | (u64::from(buf[off + 2]) << 8)
                    | u64::from(buf[off + 3]),
                4,
            ))
        }
        _ => {
            if off + 8 > buf.len() {
                bail!("varint short");
            }
            let mut v = u64::from(b & 0x3f) << 56;
            for i in 0..7 {
                v |= u64::from(buf[off + 1 + i]) << (48 - i * 8);
            }
            Ok((v, 8))
        }
    }
}

async fn resolve_udp_addr(
    resolver: &Resolver,
    host: &str,
    port: u16,
    opts: DialOptions,
) -> Result<SocketAddr> {
    resolver(host.to_string(), port, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable address for {host}:{port}"))
}

fn policy_peer(host: &str, port: u16) -> SocketAddr {
    host.parse::<std::net::IpAddr>()
        .map(|address| SocketAddr::new(address, port))
        .unwrap_or_else(|_| SocketAddr::from(([192, 0, 2, 1], port)))
}

fn make_endpoint(
    salamander: Option<&str>,
    gecko: Option<&str>,
    transport: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    peer: SocketAddr,
    hopping: Option<PortHoppingSchedule>,
    dial_opts: DialOptions,
) -> Result<Endpoint> {
    let runtime = crate::runtime::default_runtime().context("no async runtime for quinn")?;
    let policy_transport = transport.is_some();
    let obfs_enabled = gecko.is_some() || salamander.is_some();
    let inner = match transport {
        Some(transport) => transport,
        None => {
            let std_sock = bind_udp_socket_std(peer.is_ipv6(), dial_opts.for_peer(peer.ip()))
                .context("bind udp for hy2")?;
            #[cfg(target_os = "linux")]
            let gro_ctl = if obfs_enabled {
                std_sock.try_clone().ok()
            } else {
                None
            };
            let wrapped = runtime
                .wrap_udp_socket(std_sock)
                .context("wrap udp socket")?;
            #[cfg(target_os = "linux")]
            if let Some(sock) = gro_ctl {
                disable_udp_gro(&sock);
            }
            let _ = obfs_enabled;
            wrapped
        }
    };
    let inner = crate::ecn_udp::EcnUdpSocket::wrap(inner, dial_opts.ecn);
    let inner = PortHoppingUdp::wrap(inner, peer, hopping);

    let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(gpsk) = gecko {
        if gpsk.len() < 4 {
            bail!("gecko-password must be at least 4 bytes");
        }
        let psk = salamander.unwrap_or(gpsk);
        if psk.len() < 4 {
            bail!("salamander-password must be at least 4 bytes");
        }
        Arc::new(ObfsUdp::new(inner, psk.as_bytes().to_vec(), true))
    } else if let Some(psk) = salamander {
        if psk.len() < 4 {
            bail!("salamander-password must be at least 4 bytes");
        }
        Arc::new(ObfsUdp::new(inner, psk.as_bytes().to_vec(), false))
    } else {
        inner
    };

    let mut endpoint_config = quinn::EndpointConfig::default();
    if policy_transport {
        endpoint_config
            .max_udp_payload_size(POLICY_QUIC_MTU)
            .context("configure hysteria2 policy datagram receive MTU")?;
    }
    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)
        .context("create quinn endpoint")
}

#[cfg(target_os = "linux")]
fn disable_udp_gro(sock: &std::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    let off: libc::c_int = 0;
    // SAFETY: `sock` owns a live UDP file descriptor and `off` is a valid c_int.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&raw const off).cast(),
            std::mem::size_of_val(&off) as libc::socklen_t,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        debug!(%error, "hysteria2 could not disable UDP_GRO on obfuscated socket");
    }
}

fn build_transport_config(
    upload_bps: Option<u64>,
    policy_transport: bool,
    obfs_overhead: u16,
    handshake_timeout: Option<Duration>,
) -> (quinn::TransportConfig, Option<crate::brutal::BrutalControl>) {
    let mut transport = quinn::TransportConfig::default();
    crate::session::apply_liveness(&mut transport, handshake_timeout);
    transport
        .stream_receive_window(quinn::VarInt::from_u32(HY2_STREAM_RECEIVE_WINDOW))
        .receive_window(quinn::VarInt::from_u32(HY2_RECEIVE_WINDOW))
        .send_window(HY2_SEND_WINDOW)
        .max_concurrent_bidi_streams(0u32.into());
    if policy_transport {
        transport
            .initial_mtu(POLICY_QUIC_MTU)
            .min_mtu(POLICY_QUIC_MTU)
            .mtu_discovery_config(None);
    } else if obfs_overhead > 0 {
        let mut mtud = quinn::MtuDiscoveryConfig::default();
        mtud.upper_bound(DEFAULT_MTUD_UPPER_BOUND.saturating_sub(obfs_overhead));
        transport.mtu_discovery_config(Some(mtud));
    }
    let brutal_control = upload_bps.map(|bps| {
        let (factory, control) = crate::brutal::BrutalFactory::pair(bps);
        transport.congestion_controller_factory(Arc::new(factory));
        control
    });
    (transport, brutal_control)
}

#[allow(clippy::too_many_arguments)]
fn make_client_config(
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    configured_alpn: &[String],
    upload_bps: Option<u64>,
    disable_sni: bool,
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    policy_transport: bool,
    obfs_overhead: u16,
    handshake_timeout: Option<Duration>,
) -> Result<(ClientConfig, Option<crate::brutal::BrutalControl>)> {
    let alpn = if configured_alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        configured_alpn
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    };
    let tls = cached_tls_config_alpn_with_identity(
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        &alpn,
        verify_name,
        disable_sni,
        client_identity,
    )?;
    // Hysteria masquerades as HTTP/3
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|e| anyhow::anyhow!("quic tls config: {e}"))?;
    let mut client = ClientConfig::new(Arc::new(quic_tls));
    let (transport, brutal_control) = build_transport_config(
        upload_bps,
        policy_transport,
        obfs_overhead,
        handshake_timeout,
    );
    client.transport_config(Arc::new(transport));
    Ok((client, brutal_control))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerCcRx {
    Auto,
    Unlimited,
    /// Server max receive rate in **bits per second** (decoded from bytes/s).
    MaxBps(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Hy2AuthInfo {
    server_cc_rx: Option<ServerCcRx>,
    udp_enabled: Option<bool>,
}

fn parse_auth_response_headers(headers: &http::HeaderMap) -> Hy2AuthInfo {
    let server_cc_rx = headers
        .get("hysteria-cc-rx")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| {
            if value.eq_ignore_ascii_case("auto") {
                Some(ServerCcRx::Auto)
            } else if let Ok(bytes_per_sec) = value.parse::<u64>() {
                if bytes_per_sec == 0 {
                    Some(ServerCcRx::Unlimited)
                } else {
                    Some(ServerCcRx::MaxBps(crate::brutal::bytes_per_sec_to_bps(
                        bytes_per_sec,
                    )))
                }
            } else {
                debug!(header = %value, "hysteria2 ignored invalid Hysteria-CC-RX response header");
                None
            }
        });
    let udp_enabled = headers
        .get("hysteria-udp")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| {
            if value.eq_ignore_ascii_case("true") {
                Some(true)
            } else if value.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                debug!(header = %value, "hysteria2 ignored invalid Hysteria-UDP response header");
                None
            }
        });
    Hy2AuthInfo {
        server_cc_rx,
        udp_enabled,
    }
}

fn apply_server_cc_rx(control: &crate::brutal::BrutalControl, server_cc_rx: Option<ServerCcRx>) {
    match server_cc_rx {
        Some(ServerCcRx::Auto) => {
            control.enable_auto_cc();
            debug!("hysteria2 switched congestion controller to standard auto CC");
        }
        Some(ServerCcRx::MaxBps(server_rx_bps)) => {
            let (prev, effective) = control.clamp_target_bps(server_rx_bps);
            debug!(
                client_tx_bps = prev,
                server_rx_bps = server_rx_bps.max(crate::brutal::MIN_BPS),
                effective_tx_bps = effective,
                "hysteria2 negotiated Brutal TX rate from Hysteria-CC-RX"
            );
        }
        Some(ServerCcRx::Unlimited) | None => {}
    }
}

/// HTTP/3 POST /auth — status must be 233.
struct H3AuthGuard {
    driver: tokio::task::JoinHandle<()>,
    request_keeper: Option<tokio::task::JoinHandle<()>>,
    info: Hy2AuthInfo,
}

impl Drop for H3AuthGuard {
    fn drop(&mut self) {
        if let Some(request_keeper) = self.request_keeper.take() {
            request_keeper.abort();
        }
        self.driver.abort();
    }
}

async fn auth_h3(
    conn: &Connection,
    password: &str,
    download_bps: Option<u64>,
) -> Result<H3AuthGuard> {
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(h3_conn).await.context("h3 client new")?;

    let driver = spike_transport::tasks::spawn(async move {
        // Drive the connection until closed/error
        std::future::poll_fn(|cx| match driver.poll_close(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        })
        .await;
    });
    let mut guard = H3AuthGuard {
        driver,
        request_keeper: None,
        info: Hy2AuthInfo::default(),
    };

    let mut padding = [0u8; 16];
    rand::rng().fill(&mut padding);
    let pad_hex = hex::encode(padding);

    // Hysteria-CC-RX is max receive rate in **bytes/s** (0 = unknown / unlimited)
    let cc_rx = download_bps
        .map(crate::brutal::bps_to_bytes_per_sec)
        .unwrap_or(0);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", cc_rx.to_string())
        .header("Hysteria-Padding", pad_hex)
        .body(())
        .context("build auth request")?;

    let mut stream = send_request
        .send_request(req)
        .await
        .context("h3 send auth request")?;
    stream.finish().await.context("h3 finish auth request")?;

    let response = stream
        .recv_response()
        .await
        .context("h3 recv auth response")?;
    let status = response.status();
    let info = parse_auth_response_headers(response.headers());
    // Drain body
    while stream
        .recv_data()
        .await
        .context("h3 recv auth body")?
        .is_some()
    {}

    if status.as_u16() != AUTH_STATUS_OK {
        // Also accept as StatusCode if somehow mapped
        if u16::from(status) != AUTH_STATUS_OK {
            bail!(
                "hysteria2 auth failed: HTTP status {} (want {AUTH_STATUS_OK})",
                status
            );
        }
    }
    guard.info = info;
    // The h3 client closes the shared QUIC connection when its driver and last
    // request handle are dropped. Keep both alive for the Hysteria session;
    // the driver only owns HTTP/3 control state while Hysteria opens its data
    // streams and datagrams directly on the cloned Quinn connection.
    guard.request_keeper = Some(spike_transport::tasks::spawn(async move {
        let _send_request = send_request;
        std::future::pending::<()>().await;
    }));
    debug!(%status, ?info, "hysteria2 auth ok");
    Ok(guard)
}

fn encode_tcp_request(addr: &str) -> Vec<u8> {
    let mut pad = [0u8; 32];
    rand::rng().fill(&mut pad);
    let mut buf = Vec::with_capacity(64 + addr.len());
    put_varint(&mut buf, FRAME_TCP_REQUEST);
    put_varint(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    put_varint(&mut buf, pad.len() as u64);
    buf.extend_from_slice(&pad);
    buf
}

async fn read_tcp_response(recv: &mut quinn::RecvStream) -> Result<(bool, String)> {
    let mut status = [0u8; 1];
    read_exact(recv, &mut status).await?;
    let msg_len = read_varint(recv).await? as usize;
    if msg_len > 2048 {
        bail!("hysteria2 response message too long");
    }
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        read_exact(recv, &mut msg).await?;
    }
    let pad_len = read_varint(recv).await? as usize;
    if pad_len > 4096 {
        bail!("hysteria2 response padding too long");
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        read_exact(recv, &mut pad).await?;
    }
    Ok((status[0] == 0, String::from_utf8_lossy(&msg).into_owned()))
}

async fn read_exact(recv: &mut quinn::RecvStream, buf: &mut [u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = recv
            .read(&mut buf[off..])
            .await
            .context("hysteria2 read")?
            .ok_or_else(|| anyhow::anyhow!("hysteria2 unexpected EOF"))?;
        off += n;
    }
    Ok(())
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    read_exact(recv, &mut first).await?;
    let b = first[0];
    let tag = b >> 6;
    match tag {
        0 => Ok(u64::from(b & 0x3f)),
        1 => {
            let mut rest = [0u8; 1];
            read_exact(recv, &mut rest).await?;
            Ok((u64::from(b & 0x3f) << 8) | u64::from(rest[0]))
        }
        2 => {
            let mut rest = [0u8; 3];
            read_exact(recv, &mut rest).await?;
            Ok((u64::from(b & 0x3f) << 24)
                | (u64::from(rest[0]) << 16)
                | (u64::from(rest[1]) << 8)
                | u64::from(rest[2]))
        }
        _ => {
            let mut rest = [0u8; 7];
            read_exact(recv, &mut rest).await?;
            let mut v = u64::from(b & 0x3f) << 56;
            for (i, x) in rest.iter().enumerate() {
                v |= u64::from(*x) << (48 - i * 8);
            }
            Ok(v)
        }
    }
}

fn put_varint(buf: &mut Vec<u8>, n: u64) {
    if n <= 63 {
        buf.push(n as u8);
    } else if n <= 16383 {
        buf.put_u16(0x4000 | (n as u16));
    } else if n <= 1_073_741_823 {
        buf.put_u32(0x8000_0000 | (n as u32));
    } else {
        buf.put_u64(0xc000_0000_0000_0000 | n);
    }
}

/// Combined QUIC bi-stream as AsyncRead + AsyncWrite.
struct Hy2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _session: Arc<Hy2Session>,
}

impl AsyncRead for Hy2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // quinn RecvStream::poll_read uses ReadBuf
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
#[path = "hysteria2/tests.rs"]
mod tests;
