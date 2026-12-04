//! TUIC client (v4 token / v5 UUID+password) over QUIC.
//!
//! - Surge `token=...` → protocol v4: Authenticate with BLAKE3(token)
//! - `uuid=` + `password=` → protocol v5: Authenticate with TLS exporter token
//!
//! Spec v5: https://github.com/tuic-protocol/tuic/blob/master/SPEC.md

use crate::port_hopping::{PortHoppingConfig, PortHoppingSchedule, PortHoppingUdp};
use crate::quinn_datagram::PolicyUdpSocket;
use crate::resolver::Resolver;
use crate::session::{PoolTelemetry, SessionCache, SessionCell};
use crate::udp_fragment::{self, Defragmenter, Fragment};
use anyhow::{Context, Result, bail};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use spike_transport::{
    AnyStream, DialOptions, EcnMode, InterfaceBinding, IpVersion, PolicyDatagram,
    TlsClientIdentity, bind_udp_socket_std, cached_tls_config_alpn_with_identity, resolve_sni,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::debug;

const VER4: u8 = 0x04;
const VER5: u8 = 0x05;
const CMD_AUTH: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_DOMAIN: u8 = 0x00; // tuic-core: Domain=0, IPv4=1, IPv6=2
/// v5 fragments after the first carry no address.
const ADDR_NONE: u8 = 0xff;
/// `VER + CMD + ASSOC_ID(2) + PKT_ID(2) + FRAG_TOTAL + FRAG_ID + SIZE(2)`.
const V5_PACKET_HEADER_LEN: usize = 10;
const MAX_CACHED_SESSIONS: usize = 128;
const POLICY_QUIC_MTU: u16 = 1200;
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
const SEND_WINDOW: u64 = 32 * 1024 * 1024;
const UDP_REPLY_QUEUE_CAPACITY: usize = 64;
const UDP_DISSOCIATE_QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TuicConfig {
    pub server: String,
    pub port: u16,
    /// Surge-style token (v4).
    pub token: Option<String>,
    /// v5 uuid
    pub uuid: Option<String>,
    /// v5 password
    pub password: Option<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: Vec<String>,
    pub client_identity: Option<Arc<TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    pub port_hopping: Option<PortHoppingConfig>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TuicSessionKey {
    scope: String,
    config: TuicConfig,
    ipv6: bool,
    ip_version: IpVersion,
    interface: Option<InterfaceBinding>,
    ecn: EcnMode,
    policy_transport: bool,
    handshake_timeout: Option<Duration>,
}

struct TuicSession {
    conn: Connection,
    _endpoint: Endpoint,
}

/// TUIC client owner with independent TCP and UDP session caches.
pub struct TuicClient {
    sessions: SessionCache<TuicSessionKey, TuicSession>,
    udp_sessions: Arc<SessionCache<TuicSessionKey, TuicUdpSession>>,
    resolver: Resolver,
}

impl TuicClient {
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
}

fn session_key(
    cfg: &TuicConfig,
    dial_opts: DialOptions,
    scope: &str,
    policy_transport: bool,
) -> TuicSessionKey {
    TuicSessionKey {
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

impl TuicClient {
    /// Drop cached sessions whose runtime scope starts with `prefix`.
    pub fn clear_session_scopes(&self, prefix: &str) {
        self.sessions.retain(|key| !key.scope.starts_with(prefix));
        self.udp_sessions
            .retain(|key| !key.scope.starts_with(prefix));
    }
}

impl TuicClient {
    /// Open a TCP tunnel to `target_host:target_port` via TUIC.
    pub async fn dial_tcp(
        &self,
        cfg: &TuicConfig,
        target_host: &str,
        target_port: u16,
        dial_opts: DialOptions,
        scope: &str,
        mut datagram: Option<PolicyDatagram>,
    ) -> Result<AnyStream> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let key = session_key(cfg, dial_opts, scope, datagram.is_some());
        // TCP Connect on bi stream: `VER + 0x01 + ADDR` (tuic-core framing).
        let mut hdr = Vec::new();
        if cfg.token.is_some() {
            hdr.push(VER4);
        } else {
            hdr.push(VER5);
        }
        hdr.push(CMD_CONNECT);
        append_addr(&mut hdr, target_host, target_port)?;
        let cache = &self.sessions;
        for attempt in 0..2 {
            let (cell, session, reused) = match cache.get(&key) {
                Some((cell, session)) if session.conn.close_reason().is_none() => {
                    (cell, session, true)
                }
                maybe_stale => {
                    if let Some((stale_cell, _)) = maybe_stale {
                        cache.remove_if(&key, &stale_cell);
                    }
                    let config = cfg.clone();
                    let session_datagram = datagram.take();
                    let resolver = Arc::clone(&self.resolver);
                    let budget = remaining_budget(deadline, "tuic connect", dial_opts.timeout)?;
                    let (cell, session) = tokio::time::timeout(
                        budget,
                        cache.get_or_try_init(key.clone(), || async move {
                            connect_session(
                                &config,
                                dial_opts,
                                session_datagram,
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
                            "tuic connect timed out after {} ms",
                            dial_opts.timeout.as_millis()
                        )
                    })??;
                    (cell, session, false)
                }
            };

            let open_deadline = if reused && attempt == 0 {
                let remaining = remaining_budget(deadline, "tuic open_bi", dial_opts.timeout)?;
                tokio::time::Instant::now() + pooled_open_slice(remaining)
            } else {
                deadline
            };

            let open_budget = remaining_budget(open_deadline, "tuic open_bi", dial_opts.timeout);
            let opened = match open_budget {
                Ok(budget) => tokio::time::timeout(budget, session.conn.open_bi())
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "tuic open_bi timed out after {} ms",
                            dial_opts.timeout.as_millis()
                        )
                    })
                    .and_then(|result| result.context("tuic open_bi")),
                Err(error) => Err(error),
            };
            let (mut send, mut recv) = match opened {
                Ok(streams) => streams,
                Err(error) => {
                    cache.remove_if(&key, &cell);
                    if attempt == 0 && (!key.policy_transport || datagram.is_some()) {
                        debug!(%error, "tuic session open failed; rebuilding once");
                        continue;
                    }
                    return Err(error);
                }
            };
            let write_result =
                match remaining_budget(open_deadline, "tuic write Connect", dial_opts.timeout) {
                    Ok(budget) => tokio::time::timeout(budget, send.write_all(&hdr))
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!(
                                "tuic write Connect timed out after {} ms",
                                dial_opts.timeout.as_millis()
                            )
                        })
                        .and_then(|result| result.context("tuic write Connect")),
                    Err(error) => Err(error),
                };
            if let Err(error) = write_result {
                cache.remove_if(&key, &cell);
                if attempt == 0 && (!key.policy_transport || datagram.is_some()) {
                    debug!(%error, "tuic session Connect write failed; rebuilding once");
                    continue;
                }
                return Err(error);
            }

            if cfg.token.is_some() {
                // Waiting for the v4 Connect response includes the server's
                // remote target dial, so use the full dial deadline rather than
                // the short pooled open cap and only evict on transport death.
                let mut response = [0_u8; 3];
                let read_outcome = match remaining_budget(
                    deadline,
                    "tuic v4 read Connect response",
                    dial_opts.timeout,
                ) {
                    Ok(budget) => {
                        match tokio::time::timeout(budget, recv.read_exact(&mut response)).await {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(read_error)) => {
                                let connection_dead = session.conn.close_reason().is_some()
                                    || matches!(
                                        read_error,
                                        quinn::ReadExactError::ReadError(
                                            quinn::ReadError::ConnectionLost(_)
                                        )
                                    );
                                Err((
                                    anyhow::Error::new(read_error)
                                        .context("tuic v4 read Connect response"),
                                    connection_dead,
                                ))
                            }
                            Err(_) => Err((
                                anyhow::anyhow!(
                                    "tuic v4 read Connect response timed out after {} ms",
                                    dial_opts.timeout.as_millis()
                                ),
                                session.conn.close_reason().is_some(),
                            )),
                        }
                    }
                    Err(error) => Err((error, session.conn.close_reason().is_some())),
                };
                if let Err((error, connection_dead)) = read_outcome {
                    if connection_dead {
                        cache.remove_if(&key, &cell);
                        if attempt == 0
                            && (!key.policy_transport || datagram.is_some())
                            && deadline > tokio::time::Instant::now()
                        {
                            debug!(
                                %error,
                                "tuic v4 session closed during Connect response; rebuilding once"
                            );
                            continue;
                        }
                    }
                    return Err(error);
                }
                if response != [VER4, 0xff, 0x00] {
                    bail!("tuic v4 Connect failed: response {response:02x?}");
                }
            }

            return Ok(AnyStream::new(TuicStream {
                send,
                recv,
                _session: session,
            }));
        }
        unreachable!("TUIC Connect retries return from every attempt")
    }
}

fn pooled_open_slice(remaining: std::time::Duration) -> std::time::Duration {
    (remaining / 2)
        .min(std::time::Duration::from_secs(2))
        .max(std::time::Duration::from_millis(1))
        .min(remaining)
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

async fn connect_session(
    cfg: &TuicConfig,
    dial_opts: DialOptions,
    datagram: Option<PolicyDatagram>,
    resolver: &Resolver,
    deadline: tokio::time::Instant,
) -> Result<TuicSession> {
    let hopping = cfg
        .port_hopping
        .as_ref()
        .map(PortHoppingConfig::paused_schedule);
    let port = hopping
        .as_ref()
        .map(PortHoppingSchedule::current_port)
        .unwrap_or(cfg.port);

    let addr = if datagram.is_some() {
        policy_peer(&cfg.server, port)
    } else {
        let budget = remaining_budget(deadline, "tuic resolve", dial_opts.timeout)?;
        tokio::time::timeout(budget, resolve_addr(resolver, &cfg.server, port, dial_opts))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "tuic resolve timed out after {} ms",
                    dial_opts.timeout.as_millis()
                )
            })??
    };
    let (server_name, disable_sni) = resolve_sni(&cfg.server, cfg.sni.as_deref());
    debug!(%addr, sni = %server_name, "tuic quic dial");

    let policy_transport = datagram.is_some();
    let socket = datagram.map(|datagram| {
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
        socket
    });
    let mut endpoint = make_endpoint(socket, addr, hopping.clone(), dial_opts)?;
    let alpn: Vec<Vec<u8>> = if cfg.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        cfg.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    endpoint.set_default_client_config(make_client_config(
        cfg.skip_cert_verify,
        cfg.server_cert_fingerprint_sha256,
        &alpn,
        disable_sni,
        cfg.server_cert_verify_name.as_deref(),
        cfg.client_identity.as_deref(),
        policy_transport,
        dial_opts.quic_handshake_timeout,
    )?);

    let connecting = endpoint
        .connect(addr, server_name)
        .context("tuic connect setup")?;
    let handshake_budget = remaining_budget(deadline, "tuic quic handshake", dial_opts.timeout)?;
    let conn = tokio::time::timeout(handshake_budget, connecting)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "tuic quic handshake timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })?
        .context("tuic quic handshake")?;

    // Authenticate on uni stream
    let auth_budget = remaining_budget(deadline, "tuic auth", dial_opts.timeout)?;
    tokio::time::timeout(auth_budget, async {
        if let Some(token) = &cfg.token {
            auth_v4(&conn, token).await
        } else if let (Some(uuid), Some(password)) = (&cfg.uuid, &cfg.password) {
            auth_v5(&conn, uuid, password).await
        } else {
            bail!("tuic requires token= (v4) or uuid=+password= (v5)");
        }
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "tuic auth timed out after {} ms",
            dial_opts.timeout.as_millis()
        )
    })??;
    if let Some(schedule) = &hopping {
        schedule.activate();
    }

    Ok(TuicSession {
        conn,
        _endpoint: endpoint,
    })
}

/// Long-lived TUIC connection for multiplexed UDP associations.
pub struct TuicUdpConn {
    session: Arc<TuicUdpSession>,
    reply_tx: mpsc::Sender<TuicUdpPacket>,
    reply_rx: mpsc::Receiver<TuicUdpPacket>,
    assoc_id: Option<u32>,
    next_pkt: u16,
}

type TuicUdpPacket = (String, u16, Vec<u8>);

struct TuicUdpSession {
    conn: Connection,
    _endpoint: Endpoint,
    ver: u8,
    router: Arc<TuicUdpRouter>,
    dissociate_tx: mpsc::Sender<u32>,
    retired: AtomicBool,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct TuicUdpRouter {
    routes: Mutex<HashMap<u32, mpsc::Sender<TuicUdpPacket>>>,
    next_assoc: AtomicU32,
}

pub struct TuicUdpLease {
    conn: Option<TuicUdpConn>,
    key: Option<TuicSessionKey>,
    cell: Option<SessionCell<TuicUdpSession>>,
    cache: Weak<SessionCache<TuicSessionKey, TuicUdpSession>>,
    failed: bool,
}

impl TuicClient {
    /// Lease a pooled UDP association, resolving only when a new session is needed.
    pub async fn lease_udp(
        &self,
        cfg: &TuicConfig,
        dial_opts: DialOptions,
        scope: &str,
        mut datagram: Option<PolicyDatagram>,
    ) -> Result<TuicUdpLease> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let key = session_key(cfg, dial_opts, scope, datagram.is_some());
        let cache = Arc::clone(&self.udp_sessions);
        let resolver = Arc::clone(&self.resolver);
        let (cell, session) = match cache.get(&key) {
            Some((cell, session)) if session.is_reusable() => (cell, session),
            maybe_stale => {
                if let Some((cell, _)) = maybe_stale {
                    cache.remove_if(&key, &cell);
                }
                let config = cfg.clone();
                let budget = remaining_budget(deadline, "tuic-udp connect", dial_opts.timeout)?;
                tokio::time::timeout(
                    budget,
                    cache.get_or_try_init(key.clone(), || async move {
                        TuicUdpSession::connect(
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
                        "tuic-udp connect timed out after {} ms",
                        dial_opts.timeout.as_millis()
                    )
                })??
            }
        };
        Ok(TuicUdpLease {
            conn: Some(TuicUdpConn::new(session)),
            key: Some(key),
            cell: Some(cell),
            cache: Arc::downgrade(&cache),
            failed: false,
        })
    }

    /// Open an unpooled native UDP association for the one-shot relay path.
    pub async fn connect_udp(
        &self,
        cfg: &TuicConfig,
        dial_opts: DialOptions,
    ) -> Result<TuicUdpConn> {
        let deadline = tokio::time::Instant::now() + dial_opts.timeout;
        let session = Arc::new(
            TuicUdpSession::connect(cfg, dial_opts, None, &self.resolver, deadline).await?,
        );
        Ok(TuicUdpConn::new(session))
    }
}

impl TuicUdpLease {
    pub async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let result = self
            .conn
            .as_mut()
            .expect("TUIC UDP lease was already released")
            .send(host, port, payload)
            .await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub async fn recv(&mut self) -> Result<TuicUdpPacket> {
        let result = self
            .conn
            .as_mut()
            .expect("TUIC UDP lease was already released")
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

impl Drop for TuicUdpLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

impl TuicUdpConn {
    fn new(session: Arc<TuicUdpSession>) -> Self {
        let (reply_tx, reply_rx) = mpsc::channel(UDP_REPLY_QUEUE_CAPACITY);
        Self {
            session,
            reply_tx,
            reply_rx,
            assoc_id: None,
            next_pkt: 1,
        }
    }

    fn release_reusable(self) -> bool {
        let session = Arc::clone(&self.session);
        drop(self);
        session.is_reusable()
    }

    pub async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let assoc_id = match self.assoc_id {
            Some(assoc_id) => assoc_id,
            None => {
                let assoc_id = self.session.register_association(self.reply_tx.clone())?;
                self.assoc_id = Some(assoc_id);
                assoc_id
            }
        };
        let pkt_id = self.next_pkt;
        self.next_pkt = self.next_pkt.wrapping_add(1);
        self.session
            .send_udp_payload(assoc_id, pkt_id, host, port, payload)
    }

    pub async fn recv(&mut self) -> Result<TuicUdpPacket> {
        self.reply_rx
            .recv()
            .await
            .context("tuic-udp connection closed")
    }
}

impl Drop for TuicUdpConn {
    fn drop(&mut self) {
        if let Some(assoc_id) = self.assoc_id.take() {
            self.session.dissociate(assoc_id);
        }
    }
}

impl TuicUdpSession {
    fn register_association(
        &self,
        reply_tx: tokio::sync::mpsc::Sender<TuicUdpPacket>,
    ) -> Result<u32> {
        self.router.register(self.ver, reply_tx)
    }

    fn send_udp_payload(
        &self,
        assoc_id: u32,
        pkt_id: u16,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<()> {
        let datagrams = if self.ver == VER5 {
            let max = self
                .conn
                .max_datagram_size()
                .context("tuic-udp peer does not accept datagrams")?;
            v5_packet_datagrams(assoc_id as u16, pkt_id, host, port, payload, max)?
        } else {
            let mut msg = Vec::with_capacity(32 + payload.len());
            msg.push(VER4);
            msg.push(CMD_PACKET);
            msg.extend_from_slice(&assoc_id.to_be_bytes());
            msg.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            append_addr(&mut msg, host, port)?;
            msg.extend_from_slice(payload);
            vec![msg]
        };
        for datagram in datagrams {
            self.conn
                .send_datagram(bytes::Bytes::from(datagram))
                .map_err(|e| anyhow::anyhow!("tuic-udp send_datagram: {e}"))?;
        }
        Ok(())
    }

    fn dissociate(&self, assoc_id: u32) {
        self.router.unregister(assoc_id);
        match self.dissociate_tx.try_send(assoc_id) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(
                    assoc_id,
                    "tuic UDP dissociate queue full; retiring session from new leases"
                );
                self.retired.store(true, Ordering::Release);
                if tokio::runtime::Handle::try_current().is_ok() {
                    let conn = self.conn.clone();
                    let ver = self.ver;
                    spike_transport::tasks::spawn(async move {
                        if let Err(error) = send_dissociate(&conn, ver, assoc_id).await {
                            debug!(%error, assoc_id, "tuic overflow UDP dissociate failed");
                        }
                    });
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.retired.store(true, Ordering::Release);
            }
        }
    }
    async fn connect(
        cfg: &TuicConfig,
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
        let addr = if datagram.is_some() {
            policy_peer(&cfg.server, port)
        } else {
            let budget = remaining_budget(deadline, "tuic-udp resolve", dial_opts.timeout)?;
            tokio::time::timeout(budget, resolve_addr(resolver, &cfg.server, port, dial_opts))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "tuic-udp resolve timed out after {} ms",
                        dial_opts.timeout.as_millis()
                    )
                })??
        };
        let (server_name, disable_sni) = resolve_sni(&cfg.server, cfg.sni.as_deref());
        let policy_transport = datagram.is_some();
        let socket = datagram.map(|datagram| {
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
            socket
        });
        let mut endpoint = make_endpoint(socket, addr, hopping.clone(), dial_opts)?;
        let alpn: Vec<Vec<u8>> = if cfg.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            cfg.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        endpoint.set_default_client_config(make_client_config(
            cfg.skip_cert_verify,
            cfg.server_cert_fingerprint_sha256,
            &alpn,
            disable_sni,
            cfg.server_cert_verify_name.as_deref(),
            cfg.client_identity.as_deref(),
            policy_transport,
            dial_opts.quic_handshake_timeout,
        )?);
        let connecting = endpoint
            .connect(addr, server_name)
            .context("tuic-udp connect setup")?;
        let handshake_budget =
            remaining_budget(deadline, "tuic-udp quic handshake", dial_opts.timeout)?;
        let conn = tokio::time::timeout(handshake_budget, connecting)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "tuic-udp quic handshake timed out after {} ms",
                    dial_opts.timeout.as_millis()
                )
            })?
            .context("tuic-udp quic handshake")?;
        let auth_budget = remaining_budget(deadline, "tuic-udp auth", dial_opts.timeout)?;
        let ver = tokio::time::timeout(auth_budget, async {
            if let Some(token) = &cfg.token {
                auth_v4(&conn, token).await?;
                Ok(VER4)
            } else if let (Some(uuid), Some(password)) = (&cfg.uuid, &cfg.password) {
                auth_v5(&conn, uuid, password).await?;
                Ok(VER5)
            } else {
                bail!("tuic-udp requires token= (v4) or uuid=+password= (v5)");
            }
        })
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "tuic-udp auth timed out after {} ms",
                dial_opts.timeout.as_millis()
            )
        })??;
        if let Some(schedule) = &hopping {
            schedule.activate();
        }
        let router = Arc::new(TuicUdpRouter::default());
        let reader_conn = conn.clone();
        let reader_router = Arc::clone(&router);
        let reader = spike_transport::tasks::spawn(async move {
            let mut defragmenter = Defragmenter::default();
            loop {
                match reader_conn.read_datagram().await {
                    Ok(packet) => reader_router.route(&packet, ver, &mut defragmenter),
                    Err(error) => {
                        debug!(%error, "tuic UDP session reader stopped");
                        reader_router.close();
                        break;
                    }
                }
            }
        });
        let (dissociate_tx, mut dissociate_rx) = mpsc::channel(UDP_DISSOCIATE_QUEUE_CAPACITY);
        let writer_conn = conn.clone();
        let writer = spike_transport::tasks::spawn(async move {
            while let Some(assoc_id) = dissociate_rx.recv().await {
                if let Err(error) = send_dissociate(&writer_conn, ver, assoc_id).await {
                    debug!(%error, "tuic UDP dissociate failed");
                    break;
                }
            }
        });
        Ok(Self {
            conn,
            _endpoint: endpoint,
            ver,
            router,
            dissociate_tx,
            retired: AtomicBool::new(false),
            reader,
            writer,
        })
    }

    fn is_reusable(&self) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && !self.reader.is_finished()
            && !self.writer.is_finished()
    }
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl TuicUdpRouter {
    fn register(&self, ver: u8, sender: mpsc::Sender<TuicUdpPacket>) -> Result<u32> {
        let mut routes = self.routes.lock().unwrap();
        for _ in 0..=u16::MAX {
            let candidate = self.next_assoc.fetch_add(1, Ordering::Relaxed);
            let assoc_id = if ver == VER5 {
                candidate & u16::MAX as u32
            } else {
                candidate
            };
            if let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(assoc_id) {
                entry.insert(sender);
                return Ok(assoc_id);
            }
        }
        bail!("TUIC UDP session exhausted association IDs")
    }

    fn unregister(&self, assoc_id: u32) {
        self.routes.lock().unwrap().remove(&assoc_id);
    }

    fn route(&self, packet: &[u8], ver: u8, defragmenter: &mut Defragmenter<(String, u16)>) {
        let fragment = parse_tuic_packet(packet, ver);
        let assoc_id = fragment.as_ref().map_or(0, |fragment| fragment.session);
        let ((host, port), payload) = match fragment.and_then(|f| defragmenter.push(f)) {
            Ok(Some(packet)) => packet,
            Ok(None) => return,
            Err(error) => {
                debug!(%error, "discarding malformed TUIC UDP packet");
                return;
            }
        };
        let sender = self.routes.lock().unwrap().get(&assoc_id).cloned();
        let Some(sender) = sender else {
            return;
        };
        match sender.try_send((host, port, payload)) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => self.unregister(assoc_id),
        }
    }

    fn close(&self) {
        self.routes.lock().unwrap().clear();
    }
}

async fn send_dissociate(conn: &Connection, ver: u8, assoc_id: u32) -> Result<()> {
    let mut stream = conn.open_uni().await.context("tuic open_uni dissociate")?;
    stream
        .write_all(&dissociate_message(ver, assoc_id))
        .await
        .context("tuic write Dissociate")?;
    stream.finish().context("tuic Dissociate finish")
}

fn dissociate_message(ver: u8, assoc_id: u32) -> Vec<u8> {
    let mut message = Vec::with_capacity(if ver == VER5 { 4 } else { 6 });
    message.push(ver);
    message.push(CMD_DISSOCIATE);
    if ver == VER5 {
        message.extend_from_slice(&(assoc_id as u16).to_be_bytes());
    } else {
        message.extend_from_slice(&assoc_id.to_be_bytes());
    }
    message
}

fn make_endpoint(
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    peer: SocketAddr,
    hopping: Option<PortHoppingSchedule>,
    dial_opts: DialOptions,
) -> Result<Endpoint> {
    let runtime = crate::runtime::default_runtime().context("no async runtime for quinn")?;
    let policy_transport = socket.is_some();
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let socket = bind_udp_socket_std(peer.is_ipv6(), dial_opts.for_peer(peer.ip()))
                .context("bind UDP for TUIC")?;
            runtime
                .wrap_udp_socket(socket)
                .context("wrap TUIC UDP socket")?
        }
    };
    let socket = crate::ecn_udp::EcnUdpSocket::wrap(socket, dial_opts.ecn);
    let socket = PortHoppingUdp::wrap(socket, peer, hopping);
    let mut endpoint_config = quinn::EndpointConfig::default();
    if policy_transport {
        endpoint_config
            .max_udp_payload_size(POLICY_QUIC_MTU)
            .context("configure TUIC policy datagram receive MTU")?;
    }
    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)
        .context("create TUIC quinn endpoint")
}

/// Encodes one v5 UDP packet, splitting the payload when it does not fit in a
/// single datagram of `max` bytes. Only the first fragment carries the address.
fn v5_packet_datagrams(
    assoc_id: u16,
    pkt_id: u16,
    host: &str,
    port: u16,
    payload: &[u8],
    max: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut addr = Vec::new();
    append_addr(&mut addr, host, port)?;
    let chunks = udp_fragment::split(
        payload,
        max.saturating_sub(V5_PACKET_HEADER_LEN + addr.len()),
        max.saturating_sub(V5_PACKET_HEADER_LEN + 1),
    )
    .with_context(|| {
        format!(
            "tuic-udp payload of {} bytes does not fit {max}-byte datagrams",
            payload.len()
        )
    })?;
    let total = chunks.len() as u8;
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(id, chunk)| {
            let mut msg = Vec::with_capacity(V5_PACKET_HEADER_LEN + addr.len() + chunk.len());
            msg.extend_from_slice(&[VER5, CMD_PACKET]);
            msg.extend_from_slice(&assoc_id.to_be_bytes());
            msg.extend_from_slice(&pkt_id.to_be_bytes());
            msg.extend_from_slice(&[total, id as u8]);
            msg.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            if id == 0 {
                msg.extend_from_slice(&addr);
            } else {
                msg.push(ADDR_NONE);
            }
            msg.extend_from_slice(chunk);
            msg
        })
        .collect())
}

fn parse_tuic_packet(buf: &[u8], ver: u8) -> Result<Fragment<'_, (String, u16)>> {
    if buf.len() < 4 {
        bail!("tuic-udp reply short");
    }
    if buf[0] != ver || buf[1] != CMD_PACKET {
        bail!("tuic-udp unexpected reply header");
    }
    if ver == VER5 {
        if buf.len() < 10 {
            bail!("tuic-udp v5 reply short");
        }
        let assoc_id = u16::from_be_bytes([buf[2], buf[3]]) as u32;
        let packet = u16::from_be_bytes([buf[4], buf[5]]);
        let (total, id) = (buf[6], buf[7]);
        let size = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let (address, rest) = if buf.get(V5_PACKET_HEADER_LEN) == Some(&ADDR_NONE) {
            (None, &buf[V5_PACKET_HEADER_LEN + 1..])
        } else {
            let (host, port, rest) = parse_addr_at(&buf[V5_PACKET_HEADER_LEN..])?;
            (Some((host, port)), rest)
        };
        if rest.len() < size {
            bail!("tuic-udp payload short");
        }
        Ok(Fragment {
            session: assoc_id,
            packet,
            id,
            total,
            address,
            payload: &rest[..size],
        })
    } else {
        if buf.len() < 8 {
            bail!("tuic-udp v4 reply short");
        }
        let assoc_id = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let size = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let (host, port, rest) = parse_addr_at(&buf[8..])?;
        if rest.len() < size {
            bail!("tuic-udp v4 payload short");
        }
        Ok(Fragment {
            session: assoc_id,
            packet: 0,
            id: 0,
            total: 1,
            address: Some((host, port)),
            payload: &rest[..size],
        })
    }
}

fn parse_addr_at(buf: &[u8]) -> Result<(String, u16, &[u8])> {
    if buf.is_empty() {
        bail!("tuic addr empty");
    }
    match buf[0] {
        ADDR_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                bail!("tuic ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((host, port, &buf[7..]))
        }
        ADDR_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                bail!("tuic ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[1..17]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((host, port, &buf[19..]))
        }
        ADDR_DOMAIN => {
            if buf.len() < 2 {
                bail!("tuic domain short");
            }
            let n = buf[1] as usize;
            if buf.len() < 2 + n + 2 {
                bail!("tuic domain short");
            }
            let host = String::from_utf8_lossy(&buf[2..2 + n]).into_owned();
            let port = u16::from_be_bytes([buf[2 + n], buf[3 + n]]);
            Ok((host, port, &buf[4 + n..]))
        }
        _ => bail!("tuic bad addr type {}", buf[0]),
    }
}

async fn auth_v4(conn: &Connection, token: &str) -> Result<()> {
    let tkn = blake3::hash(token.as_bytes());
    let mut msg = Vec::with_capacity(2 + 32);
    msg.push(VER4);
    msg.push(CMD_AUTH);
    msg.extend_from_slice(tkn.as_bytes());
    let mut uni = conn.open_uni().await.context("tuic open_uni auth")?;
    uni.write_all(&msg).await?;
    uni.finish().context("tuic auth finish")?;
    Ok(())
}

async fn auth_v5(conn: &Connection, uuid: &str, password: &str) -> Result<()> {
    let uuid_bytes = parse_uuid(uuid)?;
    // TOKEN = TLS exporter(label = UUID bytes (16), context = password, 32 bytes)
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, &uuid_bytes, password.as_bytes())
        .map_err(|e| anyhow::anyhow!("tuic export_keying_material: {e:?}"))?;

    // tuic-core framing: `VER(1) + 0x00 + UUID(16) + TOKEN(32)`
    let mut msg = Vec::with_capacity(2 + 16 + 32);
    msg.push(VER5);
    msg.push(CMD_AUTH);
    msg.extend_from_slice(&uuid_bytes);
    msg.extend_from_slice(&token);
    let mut uni = conn.open_uni().await.context("tuic open_uni auth v5")?;
    uni.write_all(&msg).await?;
    uni.finish().context("tuic auth finish")?;
    Ok(())
}

fn append_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(ADDR_IPV4);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(ADDR_IPV6);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.len() > 255 {
            bail!("hostname too long");
        }
        out.push(ADDR_DOMAIN);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        bail!("invalid uuid `{s}`");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid uuid hex"))?;
    }
    Ok(out)
}

async fn resolve_addr(
    resolver: &Resolver,
    host: &str,
    port: u16,
    opts: DialOptions,
) -> Result<SocketAddr> {
    resolver(host.to_string(), port, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no address for {host}:{port}"))
}

fn policy_peer(host: &str, port: u16) -> SocketAddr {
    host.parse::<std::net::IpAddr>()
        .map(|address| SocketAddr::new(address, port))
        .unwrap_or_else(|_| SocketAddr::from(([192, 0, 2, 1], port)))
}

#[allow(clippy::too_many_arguments)]
fn make_client_config(
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    disable_sni: bool,
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    policy_transport: bool,
    handshake_timeout: Option<Duration>,
) -> Result<ClientConfig> {
    let tls = cached_tls_config_alpn_with_identity(
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        disable_sni,
        client_identity,
    )?;
    let quic_tls =
        QuicClientConfig::try_from((*tls).clone()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut config = ClientConfig::new(Arc::new(quic_tls));
    config.transport_config(Arc::new(make_transport_config(
        policy_transport,
        handshake_timeout,
    )));
    Ok(config)
}

fn make_transport_config(
    policy_transport: bool,
    handshake_timeout: Option<Duration>,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // TUIC v5 has no CONNECT acknowledgement, so transport liveness must
    // expire a cached session after a server or network restart.
    crate::session::apply_liveness(&mut transport, handshake_timeout);
    transport
        .stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .receive_window(quinn::VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
        .max_concurrent_bidi_streams(0u32.into());
    if policy_transport {
        // The abstract socket cannot discover the physical path after the
        // lower policy adds its own envelope, so advertise and retain QUIC's
        // universally safe minimum instead of probing the inner path MTU.
        transport
            .initial_mtu(POLICY_QUIC_MTU)
            .min_mtu(POLICY_QUIC_MTU)
            .mtu_discovery_config(None);
    }
    transport
}

struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _session: Arc<TuicSession>,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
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
mod tests {
    use super::*;

    #[test]
    fn uuid_parse() {
        let u = parse_uuid("2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365").unwrap();
        assert_eq!(u[0], 0x2d);
    }

    #[test]
    fn blake3_token_len() {
        let t = blake3::hash(b"pwd");
        assert_eq!(t.as_bytes().len(), 32);
    }

    #[tokio::test]
    async fn udp_router_demultiplexes_shared_v5_associations() {
        let router = TuicUdpRouter::default();
        let (first_tx, mut first_rx) = mpsc::channel(1);
        let (second_tx, mut second_rx) = mpsc::channel(1);
        let first_id = router.register(VER5, first_tx).unwrap();
        let second_id = router.register(VER5, second_tx).unwrap();
        assert_ne!(first_id, second_id);

        let mut packet = vec![VER5, CMD_PACKET];
        packet.extend_from_slice(&(second_id as u16).to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&[1, 0]);
        packet.extend_from_slice(&4_u16.to_be_bytes());
        append_addr(&mut packet, "127.0.0.1", 53).unwrap();
        packet.extend_from_slice(b"pong");
        router.route(&packet, VER5, &mut Defragmenter::default());

        assert!(first_rx.try_recv().is_err());
        assert_eq!(
            second_rx.recv().await.unwrap(),
            ("127.0.0.1".into(), 53, b"pong".to_vec())
        );
    }

    #[tokio::test]
    async fn v5_packets_fragment_to_datagram_limit_and_reassemble() {
        let payload: Vec<u8> = (0..1300_u16).map(|i| i as u8).collect();
        let datagrams = v5_packet_datagrams(7, 9, "quic.example.test", 443, &payload, 600).unwrap();
        assert_eq!(datagrams.len(), 3);
        assert!(datagrams.iter().all(|datagram| datagram.len() <= 600));
        assert_eq!(datagrams[0][V5_PACKET_HEADER_LEN], ADDR_DOMAIN);
        assert_eq!(datagrams[1][V5_PACKET_HEADER_LEN], ADDR_NONE);
        assert_eq!(&datagrams[2][6..8], &[3, 2]);
        assert_eq!(
            v5_packet_datagrams(7, 9, "quic.example.test", 443, b"ok", 600)
                .unwrap()
                .len(),
            1
        );
        assert!(v5_packet_datagrams(7, 9, "quic.example.test", 443, &payload, 20).is_err());

        let router = TuicUdpRouter::default();
        let (tx, mut rx) = mpsc::channel(1);
        let assoc_id = router.register(VER5, tx).unwrap();
        let datagrams =
            v5_packet_datagrams(assoc_id as u16, 9, "192.0.2.1", 443, &payload, 600).unwrap();
        let mut defragmenter = Defragmenter::default();
        for datagram in datagrams.iter().rev() {
            router.route(datagram, VER5, &mut defragmenter);
        }
        assert_eq!(rx.recv().await.unwrap(), ("192.0.2.1".into(), 443, payload));
    }

    #[test]
    fn dissociate_messages_use_versioned_association_width() {
        assert_eq!(
            dissociate_message(VER5, 0x1234),
            [VER5, CMD_DISSOCIATE, 0x12, 0x34]
        );
        assert_eq!(
            dissociate_message(VER4, 0x1234_5678),
            [VER4, CMD_DISSOCIATE, 0x12, 0x34, 0x56, 0x78]
        );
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
        let addr = resolve_addr(
            &resolver,
            "origin.example.test",
            443,
            DialOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(addr, "127.0.0.1:443".parse().unwrap());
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

    fn tuic_test_endpoint() -> quinn::Endpoint {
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
        let server = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    fn tuic_v4_test_config(port: u16) -> TuicConfig {
        TuicConfig {
            server: "127.0.0.1".into(),
            port,
            token: Some("mock-token".into()),
            uuid: None,
            password: None,
            sni: Some("proxy.example.test".into()),
            skip_cert_verify: true,
            server_cert_fingerprint_sha256: None,
            alpn: Vec::new(),
            client_identity: None,
            server_cert_verify_name: None,
            port_hopping: None,
        }
    }

    fn tuic_test_client() -> TuicClient {
        let tcp_metrics: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("tuic-tcp-test", 16, 1, false)));
        let udp_metrics: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("tuic-udp-test", 16, 1, false)));
        let resolver: Resolver = Arc::new(|host, port, _opts| {
            Box::pin(async move {
                let ip: std::net::IpAddr = host.parse()?;
                Ok(vec![SocketAddr::new(ip, port)])
            })
        });
        TuicClient::new(tcp_metrics, udp_metrics, resolver)
    }

    #[tokio::test]
    async fn dial_tcp_does_not_evict_concurrently_replaced_healthy_session() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let (stale_opened_tx, stale_opened_rx) = tokio::sync::oneshot::channel();
            let (close_stale_tx, close_stale_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_server = Arc::clone(&accepted);

            let server = tokio::spawn(async move {
                // Connection 1: accepts auth + bi-stream, then closes once cell2 is installed.
                let c1 = server_ep.accept().await.unwrap().await.unwrap();
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let _auth1 = c1.accept_uni().await.unwrap();

                // Connection 2: healthy replacement session that replies immediately.
                let c2 = server_ep.accept().await.unwrap().await.unwrap();
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let _auth2 = c2.accept_uni().await.unwrap();

                let (_c1_send, _c1_recv) = c1.accept_bi().await.unwrap();
                let _ = stale_opened_tx.send(());
                let _ = close_stale_rx.await;
                c1.close(0u32.into(), b"mock-stale-session");

                let (mut c2_send, mut c2_recv) = c2.accept_bi().await.unwrap();
                let mut hdr = [0u8; 64];
                let _ = c2_recv.read(&mut hdr).await.unwrap();
                c2_send.write_all(&[VER4, 0xff, 0x00]).await.unwrap();
                c2_send.finish().unwrap();

                let _ = release_rx.await;
                (server_ep, c1, c2)
            });

            let client = Arc::new(tuic_test_client());
            let cfg = tuic_v4_test_config(addr.port());
            let opts = DialOptions {
                timeout: Duration::from_millis(600),
                ..DialOptions::default()
            };
            let key = session_key(&cfg, opts, "tuic-cache-race", false);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

            let (cell1, _) = client
                .sessions
                .get_or_try_init(key.clone(), || async {
                    connect_session(&cfg, opts, None, &client.resolver, deadline)
                        .await
                        .map(Arc::new)
                })
                .await
                .unwrap();

            let s2 = Arc::new(
                connect_session(&cfg, opts, None, &client.resolver, deadline)
                    .await
                    .unwrap(),
            );

            let client_a = Arc::clone(&client);
            let cfg_a = cfg.clone();
            let dial_a = tokio::spawn(async move {
                client_a
                    .dial_tcp(
                        &cfg_a,
                        "target.example.test",
                        443,
                        opts,
                        "tuic-cache-race",
                        None,
                    )
                    .await
            });

            stale_opened_rx.await.unwrap();
            client.sessions.remove_if(&key, &cell1);
            let (cell2, _) = client
                .sessions
                .get_or_try_init(key.clone(), || async move { Ok::<_, anyhow::Error>(s2) })
                .await
                .unwrap();
            let _ = close_stale_tx.send(());

            let _stream = dial_a.await.unwrap().unwrap();
            let (after_cell, _) = client
                .sessions
                .get(&key)
                .expect("healthy cell2 was evicted");
            assert!(Arc::ptr_eq(&after_cell, &cell2));
            assert_eq!(accepted.load(Ordering::SeqCst), 2);
            let _ = release_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic cache race test timed out");
    }

    #[tokio::test]
    async fn dial_tcp_v4_times_out_when_connect_response_stalls() {
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                let _auth = conn.accept_uni().await.unwrap();
                let _bi = conn.accept_bi().await.unwrap();
                let _ = release_rx.await;
                (server_ep, conn)
            });

            let client = tuic_test_client();
            let cfg = tuic_v4_test_config(addr.port());
            let opts = DialOptions {
                timeout: Duration::from_millis(120),
                ..DialOptions::default()
            };
            let err = client
                .dial_tcp(
                    &cfg,
                    "target.example.test",
                    443,
                    opts,
                    "tuic-v4-timeout",
                    None,
                )
                .await
                .err()
                .expect("stalled v4 Connect response must time out");
            assert!(err.to_string().contains("timed out"), "{err}");
            let _ = release_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic v4 timeout test timed out");
    }

    #[tokio::test]
    async fn one_way_udp_lease_does_not_evict_shared_session() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_server = Arc::clone(&accepted);
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();

            let server = tokio::spawn(async move {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let _auth = conn.accept_uni().await.unwrap();
                let d1 = conn.read_datagram().await.unwrap();
                let d2 = conn.read_datagram().await.unwrap();
                let _ = seen_tx.send((d1.len(), d2.len()));
                let _ = done_rx.await;
                (server_ep, conn)
            });

            let client = tuic_test_client();
            let cfg = tuic_v4_test_config(addr.port());
            let opts = DialOptions::default();

            let mut lease1 = client
                .lease_udp(&cfg, opts, "tuic-udp-oneway", None)
                .await
                .unwrap();
            lease1.send("192.0.2.1", 53, b"one-way").await.unwrap();
            lease1.release();

            let mut lease2 = client
                .lease_udp(&cfg, opts, "tuic-udp-oneway", None)
                .await
                .unwrap();
            lease2.send("198.51.100.1", 53, b"second").await.unwrap();

            let (len1, len2) = seen_rx.await.unwrap();
            assert!(len1 > 0 && len2 > 0);
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                1,
                "one-way UDP lease must not evict shared TUIC session"
            );
            lease2.release();
            let _ = done_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic one-way udp reuse test timed out");
    }

    #[tokio::test]
    async fn full_dissociate_queue_retires_session_without_closing_active_connection() {
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                let _auth = conn.accept_uni().await.unwrap();
                let _ = done_rx.await;
                (server_ep, conn)
            });

            let client = tuic_test_client();
            let cfg = tuic_v4_test_config(addr.port());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut session = TuicUdpSession::connect(
                &cfg,
                DialOptions::default(),
                None,
                &client.resolver,
                deadline,
            )
            .await
            .unwrap();

            // Replace dissociate_tx with a full channel whose receiver is held open
            // to simulate queue backpressure under burst dissociation.
            let (full_tx, _hold_rx) = mpsc::channel(1);
            full_tx.try_send(1).unwrap();
            session.dissociate_tx = full_tx;

            assert!(session.is_reusable());
            session.dissociate(2);
            assert!(
                !session.is_reusable(),
                "full dissociate queue must mark session non-reusable for new leases"
            );
            assert!(
                session.conn.close_reason().is_none(),
                "full dissociate queue must not close active sibling associations"
            );
            let _ = done_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic dissociate backpressure test timed out");
    }

    #[tokio::test]
    async fn dial_tcp_v4_slow_connect_response_exceeding_open_slice_succeeds_without_eviction() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        assert_eq!(
            pooled_open_slice(Duration::from_secs(10)),
            Duration::from_secs(2)
        );
        assert_eq!(
            pooled_open_slice(Duration::from_millis(700)),
            Duration::from_millis(350)
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_server = Arc::clone(&accepted);
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();

            let server = tokio::spawn(async move {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let _auth = conn.accept_uni().await.unwrap();

                // Stream 1: warm pooled session immediately.
                let (mut s1, mut r1) = conn.accept_bi().await.unwrap();
                let mut hdr = [0u8; 64];
                let _ = r1.read(&mut hdr).await.unwrap();
                s1.write_all(&[VER4, 0xff, 0x00]).await.unwrap();
                s1.finish().unwrap();

                // Stream 2: remote target takes longer than pooled_open_slice (350ms)
                // but finishes within the full dial timeout (700ms).
                let (mut s2, mut r2) = conn.accept_bi().await.unwrap();
                let _ = r2.read(&mut hdr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(450)).await;
                s2.write_all(&[VER4, 0xff, 0x00]).await.unwrap();
                s2.finish().unwrap();

                // Stream 3: remote target returns explicit Connect error code.
                let (mut s3, mut r3) = conn.accept_bi().await.unwrap();
                let _ = r3.read(&mut hdr).await.unwrap();
                s3.write_all(&[VER4, 0xff, 0x01]).await.unwrap();
                s3.finish().unwrap();

                // Stream 4: remote target stalls past full timeout on healthy session.
                let (_s4, mut r4) = conn.accept_bi().await.unwrap();
                let _ = r4.read(&mut hdr).await.unwrap();

                let _ = release_rx.await;
                (server_ep, conn)
            });

            let client = tuic_test_client();
            let cfg = tuic_v4_test_config(addr.port());
            let opts = DialOptions {
                timeout: Duration::from_millis(700),
                ..DialOptions::default()
            };
            let key = session_key(&cfg, opts, "tuic-v4-slow-target", false);

            let warm = client
                .dial_tcp(
                    &cfg,
                    "warm.example.test",
                    443,
                    opts,
                    "tuic-v4-slow-target",
                    None,
                )
                .await
                .unwrap();
            drop(warm);
            let (cell1, _) = client.sessions.get(&key).expect("session must be cached");
            assert_eq!(accepted.load(Ordering::SeqCst), 1);

            // Slow target (>350ms open slice, <700ms full timeout) must succeed on cell1.
            let slow = client
                .dial_tcp(
                    &cfg,
                    "slow.example.test",
                    443,
                    opts,
                    "tuic-v4-slow-target",
                    None,
                )
                .await
                .expect("slow v4 target within full deadline must succeed");
            drop(slow);
            let (after_slow, _) = client
                .sessions
                .get(&key)
                .expect("slow target must not evict healthy pooled session");
            assert!(Arc::ptr_eq(&cell1, &after_slow));
            assert_eq!(accepted.load(Ordering::SeqCst), 1);

            // Connect error code must not evict the healthy pooled session.
            let err = client
                .dial_tcp(
                    &cfg,
                    "refused.example.test",
                    443,
                    opts,
                    "tuic-v4-slow-target",
                    None,
                )
                .await
                .err()
                .expect("Connect error code must fail dial");
            assert!(err.to_string().contains("Connect failed"), "{err:#}");
            let (after_reject, _) = client
                .sessions
                .get(&key)
                .expect("Connect error code must not evict healthy pooled session");
            assert!(Arc::ptr_eq(&cell1, &after_reject));
            assert_eq!(accepted.load(Ordering::SeqCst), 1);

            // Full-deadline timeout on a live QUIC session must not evict it.
            let short_opts = DialOptions {
                timeout: Duration::from_millis(120),
                ..opts
            };
            let err = client
                .dial_tcp(
                    &cfg,
                    "blackhole.example.test",
                    443,
                    short_opts,
                    "tuic-v4-slow-target",
                    None,
                )
                .await
                .err()
                .expect("stalled target must time out");
            assert!(err.to_string().contains("timed out"), "{err:#}");
            let (after_timeout, _) = client
                .sessions
                .get(&key)
                .expect("target timeout on healthy QUIC connection must not evict session");
            assert!(Arc::ptr_eq(&cell1, &after_timeout));
            assert_eq!(accepted.load(Ordering::SeqCst), 1);

            let _ = release_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic slow target test timed out");
    }

    #[test]
    fn transport_config_sets_high_bdp_windows_and_disables_server_bidi_streams() {
        let direct = format!("{:?}", make_transport_config(false, None));
        assert!(
            direct.contains(&format!(
                "stream_receive_window: {:?},",
                quinn::VarInt::from_u32(8 * 1024 * 1024)
            )),
            "{direct}"
        );
        assert!(
            direct.contains(&format!(
                "receive_window: {:?},",
                quinn::VarInt::from_u32(32 * 1024 * 1024)
            )),
            "{direct}"
        );
        assert!(
            direct.contains(&format!("send_window: {},", 32u64 * 1024 * 1024)),
            "{direct}"
        );
        assert!(
            direct.contains(&format!(
                "max_concurrent_bidi_streams: {:?},",
                quinn::VarInt::from_u32(0)
            )),
            "{direct}"
        );
        assert!(
            !direct.contains(&format!(
                "max_concurrent_uni_streams: {:?},",
                quinn::VarInt::from_u32(0)
            )),
            "server-initiated uni streams must remain enabled: {direct}"
        );
        assert!(
            direct.contains(&format!(
                "keep_alive_interval: Some({:?}),",
                crate::session::LIVENESS_KEEP_ALIVE_INTERVAL
            )),
            "{direct}"
        );

        let policy = format!("{:?}", make_transport_config(true, None));
        assert!(
            policy.contains(&format!("initial_mtu: {POLICY_QUIC_MTU},")),
            "{policy}"
        );
        assert!(
            policy.contains(&format!("min_mtu: {POLICY_QUIC_MTU},")),
            "{policy}"
        );
        assert!(policy.contains("mtu_discovery_config: None,"), "{policy}");
    }

    #[tokio::test]
    async fn client_disables_server_bidi_streams_while_allowing_server_uni_streams() {
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            let server_ep = tuic_test_endpoint();
            let addr = server_ep.local_addr().unwrap();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                let _auth = conn.accept_uni().await.unwrap();
                assert!(
                    conn.open_uni().await.is_ok(),
                    "TUIC client must still allow server-initiated uni streams"
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), conn.open_bi())
                        .await
                        .is_err(),
                    "TUIC client must advertise zero server-initiated bidi streams"
                );
                let _ = done_rx.await;
                (server_ep, conn)
            });

            let client = tuic_test_client();
            let cfg = tuic_v4_test_config(addr.port());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let _session = connect_session(
                &cfg,
                DialOptions::default(),
                None,
                &client.resolver,
                deadline,
            )
            .await
            .unwrap();
            let _ = done_tx.send(());
            server.await.unwrap();
        })
        .await
        .expect("tuic stream limit test timed out");
    }
}
