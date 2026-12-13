//! Shared QUIC session keys, endpoint/TLS/transport builders, bi-streams, and UDP leases.

use crate::ecn_udp::EcnUdpSocket;
use crate::port_hopping::{PortHoppingSchedule, PortHoppingUdp};
use crate::resolver::Resolver;
use crate::session::{SessionCache, SessionCell};
use anyhow::{Context, Result, bail};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint};
use spike_transport::{
    DialOptions, EcnMode, InterfaceBinding, IpVersion, TlsClientIdentity, bind_udp_socket_std,
    cached_tls_config_alpn_with_identity,
};
use std::future::Future;
use std::hash::Hash;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const MAX_CACHED_SESSIONS: usize = 128;
pub(crate) const POLICY_QUIC_MTU: u16 = 1200;
pub(crate) const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
pub(crate) const RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
pub(crate) const SEND_WINDOW: u64 = 32 * 1024 * 1024;
pub(crate) const UDP_REPLY_QUEUE_CAPACITY: usize = 64;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct QuicSessionKey<C> {
    pub scope: String,
    pub config: C,
    pub ipv6: bool,
    pub ip_version: IpVersion,
    pub interface: Option<InterfaceBinding>,
    pub ecn: EcnMode,
    pub policy_transport: bool,
    pub handshake_timeout: Option<Duration>,
}

impl<C: Clone> QuicSessionKey<C> {
    pub(crate) fn new(
        config: &C,
        dial_opts: DialOptions,
        scope: &str,
        policy_transport: bool,
    ) -> Self {
        Self {
            scope: scope.to_string(),
            config: config.clone(),
            ipv6: dial_opts.ipv6,
            ip_version: dial_opts.ip_version,
            interface: dial_opts.interface,
            ecn: dial_opts.ecn,
            policy_transport,
            handshake_timeout: dial_opts.quic_handshake_timeout,
        }
    }
}

/// Combined QUIC bidirectional stream keeping its owning session alive.
pub(crate) struct QuicBiStream<S> {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub _session: Arc<S>,
}

impl<S> AsyncRead for QuicBiStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for QuicBiStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

pub(crate) trait PooledUdpSession: Sized {
    type Conn: PooledUdpConn<Session = Self>;

    fn is_reusable(&self) -> bool;
}

pub(crate) trait PooledUdpConn: Sized {
    type Session: PooledUdpSession<Conn = Self>;

    fn new(session: Arc<Self::Session>) -> Self;
    fn release_reusable(self) -> bool;
    fn send_packet(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> impl Future<Output = Result<()>> + Send;
    fn recv_packet(&mut self) -> impl Future<Output = Result<(String, u16, Vec<u8>)>> + Send;
}

pub(crate) struct QuicUdpLease<C, S>
where
    C: Clone + Eq + Hash,
    S: PooledUdpSession,
{
    conn: Option<S::Conn>,
    key: Option<QuicSessionKey<C>>,
    cell: Option<SessionCell<S>>,
    cache: Weak<SessionCache<QuicSessionKey<C>, S>>,
    failed: bool,
    label: &'static str,
}

impl<C, S> QuicUdpLease<C, S>
where
    C: Clone + Eq + Hash,
    S: PooledUdpSession,
{
    pub(crate) async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let result = self
            .conn
            .as_mut()
            .unwrap_or_else(|| panic!("{} UDP lease was already released", self.label))
            .send_packet(host, port, payload)
            .await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub(crate) async fn recv(&mut self) -> Result<(String, u16, Vec<u8>)> {
        let result = self
            .conn
            .as_mut()
            .unwrap_or_else(|| panic!("{} UDP lease was already released", self.label))
            .recv_packet()
            .await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub(crate) fn release(mut self) {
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

impl<C, S> Drop for QuicUdpLease<C, S>
where
    C: Clone + Eq + Hash,
    S: PooledUdpSession,
{
    fn drop(&mut self) {
        self.release_inner();
    }
}

pub(crate) async fn lease_udp_session<C, S, F, Fut>(
    cache: &Arc<SessionCache<QuicSessionKey<C>, S>>,
    key: QuicSessionKey<C>,
    deadline: tokio::time::Instant,
    total_timeout: Duration,
    step: &str,
    label: &'static str,
    connect: F,
) -> Result<QuicUdpLease<C, S>>
where
    C: Clone + Eq + Hash + Send + Sync + 'static,
    S: PooledUdpSession + Send + Sync + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
{
    let (cell, session) = match cache.get(&key) {
        Some((cell, session)) if session.is_reusable() => (cell, session),
        maybe_stale => {
            if let Some((cell, _)) = maybe_stale {
                cache.remove_if(&key, &cell);
            }
            run_with_budget(
                deadline,
                step,
                total_timeout,
                cache.get_or_try_init(key.clone(), || async move { connect().await.map(Arc::new) }),
            )
            .await??
        }
    };
    Ok(QuicUdpLease {
        conn: Some(S::Conn::new(session)),
        key: Some(key),
        cell: Some(cell),
        cache: Arc::downgrade(cache),
        failed: false,
        label,
    })
}

pub(crate) fn remaining_budget(
    deadline: tokio::time::Instant,
    step: &str,
    total: Duration,
) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        bail!("{step} timed out after {} ms", total.as_millis());
    }
    Ok(remaining)
}

pub(crate) async fn run_with_budget<T, F: Future<Output = T>>(
    deadline: tokio::time::Instant,
    step: &str,
    total: Duration,
    fut: F,
) -> Result<T> {
    let budget = remaining_budget(deadline, step, total)?;
    tokio::time::timeout(budget, fut)
        .await
        .map_err(|_| anyhow::anyhow!("{step} timed out after {} ms", total.as_millis()))
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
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

pub(crate) async fn resolve_addr(
    resolver: &Resolver,
    host: &str,
    port: u16,
    opts: DialOptions,
) -> Result<SocketAddr> {
    resolve_addr_with_empty_prefix(resolver, host, port, opts, "no address").await
}

pub(crate) async fn resolve_addr_with_empty_prefix(
    resolver: &Resolver,
    host: &str,
    port: u16,
    opts: DialOptions,
    empty_prefix: &str,
) -> Result<SocketAddr> {
    resolver(host.to_string(), port, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("{empty_prefix} for {host}:{port}"))
}

pub(crate) fn policy_peer(host: &str, port: u16) -> SocketAddr {
    host.parse::<std::net::IpAddr>()
        .map(|address| SocketAddr::new(address, port))
        .unwrap_or_else(|_| SocketAddr::from(([192, 0, 2, 1], port)))
}

pub(crate) fn policy_peer_checked(host: &str, port: u16, opts: DialOptions) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !opts.ip_version.allows(ip, opts.ipv6) {
            bail!("address blocked by the policy IP-family setting");
        }
        return Ok(SocketAddr::new(ip, port));
    }
    // Quinn needs a SocketAddr as the connection identity, but the policy UDP
    // adapter sends by the original hostname so the lower policy owns DNS.
    // A documentation-only address avoids leaking a redundant local lookup.
    Ok(SocketAddr::from(([192, 0, 2, 1], port)))
}

pub(crate) fn make_endpoint(
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    peer: SocketAddr,
    hopping: Option<PortHoppingSchedule>,
    dial_opts: DialOptions,
    label: &str,
    disable_gro_on_linux: bool,
    wrap_socket: impl FnOnce(Arc<dyn quinn::AsyncUdpSocket>) -> Result<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<Endpoint> {
    let runtime = crate::runtime::default_runtime()
        .with_context(|| format!("no async runtime for {label}"))?;
    let policy_transport = socket.is_some();
    let inner = match socket {
        Some(socket) => socket,
        None => {
            let std_sock = bind_udp_socket_std(peer.is_ipv6(), dial_opts.for_peer(peer.ip()))
                .with_context(|| format!("bind UDP socket for {label}"))?;
            #[cfg(target_os = "linux")]
            let gro_ctl = if disable_gro_on_linux {
                std_sock.try_clone().ok()
            } else {
                None
            };
            let wrapped = runtime
                .wrap_udp_socket(std_sock)
                .with_context(|| format!("wrap {label} UDP socket"))?;
            #[cfg(target_os = "linux")]
            if let Some(sock) = gro_ctl {
                disable_udp_gro(&sock, label);
            }
            let _ = disable_gro_on_linux;
            wrapped
        }
    };
    let inner = EcnUdpSocket::wrap(inner, dial_opts.ecn);
    let inner = PortHoppingUdp::wrap(inner, peer, hopping);
    let socket = wrap_socket(inner)?;
    let mut endpoint_config = quinn::EndpointConfig::default();
    if policy_transport {
        endpoint_config
            .max_udp_payload_size(POLICY_QUIC_MTU)
            .with_context(|| format!("configure {label} policy datagram receive MTU"))?;
    }
    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)
        .with_context(|| format!("create {label} quinn endpoint"))
}

#[cfg(target_os = "linux")]
fn disable_udp_gro(sock: &std::net::UdpSocket, label: &str) {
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
        tracing::debug!(%error, "{label} could not disable UDP_GRO on obfuscated socket");
    }
}

pub(crate) fn make_transport_config(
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

pub(crate) struct QuicTlsParams<'a> {
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: &'a [String],
    pub disable_sni: bool,
    pub verify_name: Option<&'a str>,
    pub client_identity: Option<&'a TlsClientIdentity>,
    pub client_random: Option<&'a spike_transport::ClientRandomRule>,
}

pub(crate) fn make_client_config(
    tls_params: QuicTlsParams<'_>,
    transport: quinn::TransportConfig,
) -> Result<ClientConfig> {
    let alpn: Vec<Vec<u8>> = if tls_params.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        tls_params
            .alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    };
    let tls = cached_tls_config_alpn_with_identity(
        tls_params.skip_cert_verify,
        tls_params.server_cert_fingerprint_sha256,
        &alpn,
        tls_params.verify_name,
        tls_params.disable_sni,
        tls_params.client_identity,
    )?;
    let mut tls = (*tls).clone();
    if let Some(rule) = tls_params.client_random {
        tls.client_random_hook = Some(rule.hook());
    }
    let quic_tls = QuicClientConfig::try_from(tls)
        .map_err(|error| anyhow::anyhow!("quic tls config: {error}"))?;
    let mut config = ClientConfig::new(Arc::new(quic_tls));
    config.transport_config(Arc::new(transport));
    Ok(config)
}
