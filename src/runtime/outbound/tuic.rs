//! TUIC client (v4 token / v5 UUID+password) over QUIC.
//!
//! - Surge `token=...` → protocol v4: Authenticate with BLAKE3(token)
//! - `uuid=` + `password=` → protocol v5: Authenticate with TLS exporter token
//!
//! Spec v5: https://github.com/tuic-protocol/tuic/blob/master/SPEC.md

use crate::runtime::outbound::port_hopping::{
    PortHoppingConfig, PortHoppingSchedule, PortHoppingUdp,
};
use crate::runtime::outbound::quic_session::SessionCache;
use crate::runtime::outbound::quinn_datagram::PolicyUdpSocket;
use crate::runtime::stream::AnyStream;
use crate::runtime::udp_relay::PolicyDatagram;
use anyhow::{Context, Result, bail};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

const VER4: u8 = 0x04;
const VER5: u8 = 0x05;
const CMD_AUTH: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_DOMAIN: u8 = 0x00; // tuic-core: Domain=0, IPv4=1, IPv6=2
const MAX_CACHED_SESSIONS: usize = 128;
const POLICY_QUIC_MTU: u16 = 1200;
// TUIC v5 has no CONNECT acknowledgement, so transport liveness must expire a
// cached session after a server or network restart.
const SESSION_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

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
    pub client_identity: Option<Arc<crate::runtime::outbound::trojan::TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    pub port_hopping: Option<PortHoppingConfig>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TuicSessionKey {
    scope: String,
    config: TuicConfig,
    ipv6: bool,
    ip_version: crate::runtime::outbound::IpVersion,
    interface: Option<crate::runtime::outbound::InterfaceBinding>,
    ecn: crate::runtime::outbound::EcnMode,
    policy_transport: bool,
}

struct TuicSession {
    conn: Connection,
    _endpoint: Endpoint,
}

static SESSION_CACHE: OnceLock<SessionCache<TuicSessionKey, TuicSession>> = OnceLock::new();

fn session_cache() -> &'static SessionCache<TuicSessionKey, TuicSession> {
    SESSION_CACHE.get_or_init(|| SessionCache::new(MAX_CACHED_SESSIONS))
}

/// Drop cached sessions whose runtime scope starts with `prefix`.
pub(crate) fn clear_session_scopes(prefix: &str) {
    session_cache().retain(|key| !key.scope.starts_with(prefix));
}

pub async fn dial_tuic(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    dial_opts: crate::runtime::outbound::DialOptions,
    scope: &str,
) -> Result<AnyStream> {
    dial_tuic_inner(cfg, target_host, target_port, dial_opts, scope, None).await
}

pub(crate) async fn dial_tuic_over_policy(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    dial_opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    datagram: PolicyDatagram,
) -> Result<AnyStream> {
    dial_tuic_inner(
        cfg,
        target_host,
        target_port,
        dial_opts,
        scope,
        Some(datagram),
    )
    .await
}

async fn dial_tuic_inner(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    dial_opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    mut datagram: Option<PolicyDatagram>,
) -> Result<AnyStream> {
    let key = TuicSessionKey {
        scope: scope.to_string(),
        config: cfg.clone(),
        ipv6: dial_opts.ipv6,
        ip_version: dial_opts.ip_version,
        interface: dial_opts.interface,
        ecn: dial_opts.ecn,
        policy_transport: datagram.is_some(),
    };
    // TCP Connect on bi stream: `VER + 0x01 + ADDR` (tuic-core framing).
    let mut hdr = Vec::new();
    if cfg.token.is_some() {
        hdr.push(VER4);
    } else {
        hdr.push(VER5);
    }
    hdr.push(CMD_CONNECT);
    append_addr(&mut hdr, target_host, target_port)?;
    let cache = session_cache();
    for attempt in 0..2 {
        let cached = cache
            .get(&key)
            .filter(|(_, session)| session.conn.close_reason().is_none());
        let (cell, session) = if let Some(cached) = cached {
            cached
        } else {
            if let Some((cell, _)) = cache.get(&key) {
                cache.remove_if(&key, &cell);
            }
            let config = cfg.clone();
            let session_datagram = datagram.take();
            cache
                .get_or_try_init(key.clone(), || async move {
                    connect_session(&config, dial_opts, session_datagram)
                        .await
                        .map(Arc::new)
                })
                .await?
        };

        let (mut send, mut recv) = match session.conn.open_bi().await {
            Ok(streams) => streams,
            Err(error) => {
                cache.remove_if(&key, &cell);
                if attempt == 0 && (!key.policy_transport || datagram.is_some()) {
                    debug!(%error, "tuic session open failed; rebuilding once");
                    continue;
                }
                return Err(error).context("tuic open_bi");
            }
        };
        if let Err(error) = send.write_all(&hdr).await {
            cache.remove_if(&key, &cell);
            if attempt == 0 && (!key.policy_transport || datagram.is_some()) {
                debug!(%error, "tuic session Connect write failed; rebuilding once");
                continue;
            }
            return Err(error).context("tuic write Connect");
        }

        if cfg.token.is_some() {
            let mut response = [0_u8; 3];
            if let Err(error) = recv.read_exact(&mut response).await {
                cache.remove_if(&key, &cell);
                if attempt == 0 && (!key.policy_transport || datagram.is_some()) {
                    debug!(%error, "tuic v4 Connect response failed; rebuilding once");
                    continue;
                }
                return Err(error).context("tuic v4 read Connect response");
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

async fn connect_session(
    cfg: &TuicConfig,
    dial_opts: crate::runtime::outbound::DialOptions,
    datagram: Option<PolicyDatagram>,
) -> Result<TuicSession> {
    let hopping = cfg.port_hopping.as_ref().map(PortHoppingConfig::schedule);
    let port = hopping
        .as_ref()
        .map(PortHoppingSchedule::current_port)
        .unwrap_or(cfg.port);

    let addr = if datagram.is_some() {
        policy_peer(&cfg.server, port)
    } else {
        resolve_addr(&cfg.server, port, dial_opts).await?
    };
    let (server_name, disable_sni) =
        crate::runtime::outbound::trojan::resolve_sni(&cfg.server, cfg.sni.as_deref());
    debug!(%addr, sni = %server_name, "tuic quic dial");

    let policy_transport = datagram.is_some();
    let socket = datagram.map(|datagram| {
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
        socket
    });
    let mut endpoint = make_endpoint(socket, addr, hopping, dial_opts)?;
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
    )?);

    let conn = endpoint
        .connect(addr, server_name)
        .context("tuic connect setup")?
        .await
        .context("tuic quic handshake")?;

    // Authenticate on uni stream
    if let Some(token) = &cfg.token {
        auth_v4(&conn, token).await?;
    } else if let (Some(uuid), Some(password)) = (&cfg.uuid, &cfg.password) {
        auth_v5(&conn, uuid, password).await?;
    } else {
        bail!("tuic requires token= (v4) or uuid=+password= (v5)");
    }

    Ok(TuicSession {
        conn,
        _endpoint: endpoint,
    })
}

/// One-shot TUIC UDP packet over a v4 or v5 QUIC native datagram.
#[allow(dead_code)] // kept for the UDP relay path (not yet wired)
pub async fn udp_exchange(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    dial_opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut c = TuicUdpConn::connect(cfg, dial_opts).await?;
    c.send(target_host, target_port, payload).await?;
    let (_h, _p, data) = tokio::time::timeout(std::time::Duration::from_secs(5), c.recv())
        .await
        .context("tuic-udp recv timeout")??;
    Ok(data)
}

/// Long-lived TUIC connection for multiplexed UDP associations.
pub struct TuicUdpConn {
    conn: Connection,
    _endpoint: Endpoint,
    ver: u8,
    assocs: std::collections::HashMap<(String, u16), u16>,
    next_pkt: u16,
}

impl TuicUdpConn {
    pub async fn connect(
        cfg: &TuicConfig,
        dial_opts: crate::runtime::outbound::DialOptions,
    ) -> Result<Self> {
        Self::connect_inner(cfg, dial_opts, None).await
    }

    pub(crate) async fn connect_over_policy(
        cfg: &TuicConfig,
        dial_opts: crate::runtime::outbound::DialOptions,
        datagram: PolicyDatagram,
    ) -> Result<Self> {
        Self::connect_inner(cfg, dial_opts, Some(datagram)).await
    }

    async fn connect_inner(
        cfg: &TuicConfig,
        dial_opts: crate::runtime::outbound::DialOptions,
        datagram: Option<PolicyDatagram>,
    ) -> Result<Self> {
        let hopping = cfg.port_hopping.as_ref().map(PortHoppingConfig::schedule);
        let port = hopping
            .as_ref()
            .map(PortHoppingSchedule::current_port)
            .unwrap_or(cfg.port);
        let addr = if datagram.is_some() {
            policy_peer(&cfg.server, port)
        } else {
            resolve_addr(&cfg.server, port, dial_opts).await?
        };
        let (server_name, disable_sni) =
            crate::runtime::outbound::trojan::resolve_sni(&cfg.server, cfg.sni.as_deref());
        let policy_transport = datagram.is_some();
        let socket = datagram.map(|datagram| {
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, cfg.server.clone(), addr);
            socket
        });
        let mut endpoint = make_endpoint(socket, addr, hopping, dial_opts)?;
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
        )?);
        let conn = endpoint
            .connect(addr, server_name)
            .context("tuic-udp connect setup")?
            .await
            .context("tuic-udp quic handshake")?;
        let ver = if let Some(token) = &cfg.token {
            auth_v4(&conn, token).await?;
            VER4
        } else if let (Some(uuid), Some(password)) = (&cfg.uuid, &cfg.password) {
            auth_v5(&conn, uuid, password).await?;
            VER5
        } else {
            bail!("tuic-udp requires token= (v4) or uuid=+password= (v5)");
        };
        Ok(Self {
            conn,
            _endpoint: endpoint,
            ver,
            assocs: std::collections::HashMap::new(),
            next_pkt: 1,
        })
    }

    pub async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let key = (host.to_string(), port);
        let assoc_id = *self
            .assocs
            .entry(key)
            .or_insert_with(|| rand::rng().random());
        let pkt_id = self.next_pkt;
        self.next_pkt = self.next_pkt.wrapping_add(1);
        let mut msg = Vec::with_capacity(32 + payload.len());
        msg.push(self.ver);
        if self.ver == VER5 {
            // tuic-core datagram: `VER + 0x02 + ASSOC_ID(2) + PKT_ID(2)
            // + FRAG_TOTAL(1) + FRAG_ID(1) + SIZE(2) + ADDR + PAYLOAD`
            msg.push(CMD_PACKET);
            msg.extend_from_slice(&assoc_id.to_be_bytes());
            msg.extend_from_slice(&pkt_id.to_be_bytes());
            msg.push(1);
            msg.push(0);
            msg.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            append_addr(&mut msg, host, port)?;
            msg.extend_from_slice(payload);
        } else {
            msg.push(CMD_PACKET);
            msg.extend_from_slice(&(assoc_id as u32).to_be_bytes());
            msg.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            append_addr(&mut msg, host, port)?;
            msg.extend_from_slice(payload);
        }
        self.conn
            .send_datagram(bytes::Bytes::from(msg))
            .map_err(|e| anyhow::anyhow!("tuic-udp send_datagram: {e}"))?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>)> {
        let reply = self
            .conn
            .read_datagram()
            .await
            .context("tuic-udp read_datagram")?;
        parse_tuic_packet_full(&reply, self.ver)
    }
}

fn make_endpoint(
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    peer: SocketAddr,
    hopping: Option<PortHoppingSchedule>,
    dial_opts: crate::runtime::outbound::DialOptions,
) -> Result<Endpoint> {
    let runtime = quinn::default_runtime().context("no async runtime for quinn")?;
    let policy_transport = socket.is_some();
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let socket = crate::runtime::outbound::bind_udp_socket_std(peer.is_ipv6(), dial_opts)
                .context("bind UDP for TUIC")?;
            runtime
                .wrap_udp_socket(socket)
                .context("wrap TUIC UDP socket")?
        }
    };
    let socket = crate::runtime::outbound::EcnUdpSocket::wrap(socket, dial_opts.ecn);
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

fn parse_tuic_packet_full(buf: &[u8], ver: u8) -> Result<(String, u16, Vec<u8>)> {
    if buf.len() < 4 {
        bail!("tuic-udp reply short");
    }
    if buf[0] != ver || buf[1] != CMD_PACKET {
        bail!("tuic-udp unexpected reply header");
    }
    let mut off = 2;
    if ver == VER5 {
        if buf.len() < 10 {
            bail!("tuic-udp v5 reply short");
        }
        off += 2 + 2 + 1 + 1;
        let size = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        let (host, port, rest) = parse_addr_at(&buf[off..])?;
        if rest.len() < size {
            bail!("tuic-udp payload short");
        }
        Ok((host, port, rest[..size].to_vec()))
    } else {
        if buf.len() < 8 {
            bail!("tuic-udp v4 reply short");
        }
        off += 4;
        let size = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        let (host, port, rest) = parse_addr_at(&buf[off..])?;
        if rest.len() < size {
            bail!("tuic-udp v4 payload short");
        }
        Ok((host, port, rest[..size].to_vec()))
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
    host: &str,
    port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<SocketAddr> {
    crate::runtime::outbound::resolve_addresses(host, port, opts)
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

fn make_client_config(
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    disable_sni: bool,
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    policy_transport: bool,
) -> Result<ClientConfig> {
    let tls = crate::runtime::outbound::trojan::cached_tls_config_alpn_with_identity(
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
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(SESSION_KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(
        SESSION_IDLE_TIMEOUT
            .try_into()
            .context("TUIC session idle timeout is out of range")?,
    ));
    if policy_transport {
        // The abstract socket cannot discover the physical path after the
        // lower policy adds its own envelope, so advertise and retain QUIC's
        // universally safe minimum instead of probing the inner path MTU.
        transport
            .initial_mtu(POLICY_QUIC_MTU)
            .min_mtu(POLICY_QUIC_MTU)
            .mtu_discovery_config(None);
    }
    config.transport_config(Arc::new(transport));
    Ok(config)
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
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.send).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.send).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

// need Rng for port hop
use rand::RngExt;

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
}
