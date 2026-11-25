//! Application-scoped WireGuard policy.
//!
//! BoringTun owns the WireGuard cryptographic state while the Tailscale Rust
//! smoltcp netstack exposes TCP and UDP sockets over the decrypted IP packets.
//! No host interface or route is installed.

use crate::profile::{Entry, Profile};
mod dns_flight;
pub(crate) mod editor;
mod inbound;
mod listen;

pub(crate) use inbound::{PeerInboundHandler, PeerInboundIo, PeerInboundSlot, PeerTcpConnection};

use crate::runtime::dns::{
    AddressAnswer, DnsResolver, SessionHostItem, parse_address_response, query_address_families,
};
use crate::runtime::outbound::EcnMode;
use crate::runtime::stats::{MeteredUdpSocket, RuntimeMetrics};
use crate::runtime::transport::datagram::{PolicyDatagram, UdpSessionPacket};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;
use bytes::Bytes;
use dns_flight::DnsFlights;
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{RwLock, mpsc, oneshot};
use tokio::task::JoinHandle;
use ts_netstack_smoltcp::netcore::smoltcp::phy::Medium;
use ts_netstack_smoltcp::netcore::{Channel, HasChannel, NetstackControl};
use ts_netstack_smoltcp::{CreateSocket, Netstack, WakingPipe, WakingPipeDev};

const DEFAULT_MTU: usize = 1280;
const MIN_MTU: usize = 576;
const MAX_MTU: usize = 1420;
/// Userspace netstack MTU. Keep this at the IPv4 maximum so smoltcp emits
/// complete packets instead of sharing its single egress fragmenter slot.
/// The WireGuard driver then fragments each packet against the tunnel MTU.
const NETSTACK_MTU: usize = 65_535;
const NETWORK_PACKET_QUEUE: usize = 256;
const MAX_POOLED_SESSIONS: usize = 128;
const MAX_ENDPOINT_ADDRESSES: usize = 32;
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const MAX_UDP_NAME_ENTRIES: usize = 1024;
const UDP_NAME_IDLE_TTL: Duration = Duration::from_secs(300);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const TIMER_INTERVAL: Duration = Duration::from_millis(100);
const ENDPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const EPHEMERAL_PORT_START: u16 = 49_152;
const EPHEMERAL_PORT_COUNT: u16 = 16_384;
const MAX_SOCKET_BIND_ATTEMPTS: usize = 32;
const INITIALIZATION_ALLOWANCE: Duration = Duration::from_secs(10);
const DRIVER_COMMAND_QUEUE: usize = 16;
const MAX_STATUS_ERROR_CHARS: usize = 512;
const HANDSHAKE_TRAFFIC_CLASS: u32 = 0x88;
/// Keepalive interval for peers without one when peers may connect in, so
/// their NAT mappings stay open while this node waits for connections.
const PEER_ACCESS_KEEPALIVE: u16 = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AllowedIp {
    network: IpAddr,
    prefix: u8,
}

impl AllowedIp {
    fn parse(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .with_context(|| format!("WireGuard allowed-ips `{value}` is not a CIDR"))?;
        let address = address
            .parse::<IpAddr>()
            .with_context(|| format!("invalid WireGuard allowed-ips address `{address}`"))?;
        let prefix = prefix
            .parse::<u8>()
            .with_context(|| format!("invalid WireGuard allowed-ips prefix `{prefix}`"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            bail!("WireGuard allowed-ips prefix {prefix} exceeds {max}");
        }
        Ok(Self {
            network: mask_ip(address, prefix),
            prefix,
        })
    }

    fn contains(self, address: IpAddr) -> bool {
        address.is_ipv4() == self.network.is_ipv4() && mask_ip(address, self.prefix) == self.network
    }
}

/// Whether the session netstack may use `port` for its own sockets.
fn is_ephemeral_port(port: u16) -> bool {
    port >= EPHEMERAL_PORT_START
}

fn mask_ip(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let bits = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(address) => {
            let bits = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

#[derive(Clone)]
pub(crate) struct WireGuardPeerConfig {
    public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    allowed_ips: Vec<AllowedIp>,
    endpoint_host: String,
    endpoint_port: u16,
    keepalive: Option<u16>,
    client_id: Option<[u8; 3]>,
}

impl fmt::Debug for WireGuardPeerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardPeerConfig")
            .field("public_key", &"<redacted>")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("keepalive", &self.keepalive)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl WireGuardPeerConfig {
    pub(crate) fn endpoint_host(&self) -> &str {
        &self.endpoint_host
    }

    pub(crate) fn endpoint_port(&self) -> u16 {
        self.endpoint_port
    }

    /// Peers of a listening section may omit the endpoint and are reached
    /// at the address they last connected from.
    fn has_endpoint(&self) -> bool {
        !self.endpoint_host.is_empty()
    }

    fn allows(&self, address: IpAddr) -> bool {
        self.allowed_ips
            .iter()
            .any(|allowed| allowed.contains(address))
    }
}

#[derive(Clone)]
pub struct WireGuardConfig {
    private_key: [u8; 32],
    self_ipv4: Option<Ipv4Addr>,
    self_ipv6: Option<Ipv6Addr>,
    dns_servers: Vec<DnsServer>,
    prefer_ipv6: bool,
    mtu: usize,
    allow_peer_access: bool,
    listen_port: Option<u16>,
    peers: Vec<WireGuardPeerConfig>,
    identity_digest: [u8; 32],
    ignored_underlying_reported: Arc<AtomicBool>,
}

impl fmt::Debug for WireGuardConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardConfig")
            .field("private_key", &"<redacted>")
            .field("self_ipv4", &self.self_ipv4)
            .field("self_ipv6", &self.self_ipv6)
            .field("dns_servers", &self.dns_servers)
            .field("prefer_ipv6", &self.prefer_ipv6)
            .field("mtu", &self.mtu)
            .field("allow_peer_access", &self.allow_peer_access)
            .field("listen_port", &self.listen_port)
            .field("peers", &self.peers)
            .finish()
    }
}

impl WireGuardConfig {
    pub(super) fn history_fingerprint(&self) -> [u8; 32] {
        let Self {
            private_key,
            self_ipv4,
            self_ipv6,
            dns_servers,
            prefer_ipv6,
            mtu,
            allow_peer_access,
            listen_port,
            peers,
            identity_digest: _,
            ignored_underlying_reported: _,
        } = self;
        let dns = dns_servers
            .iter()
            .map(|server| match server {
                DnsServer::Address(address) => serde_json::json!(["address", address]),
                DnsServer::System => serde_json::json!(["system"]),
            })
            .collect::<Vec<_>>();
        let peers = peers
            .iter()
            .map(|peer| {
                let WireGuardPeerConfig {
                    public_key,
                    preshared_key,
                    allowed_ips,
                    endpoint_host,
                    endpoint_port,
                    keepalive,
                    client_id,
                } = peer;
                let allowed = allowed_ips
                    .iter()
                    .map(|AllowedIp { network, prefix }| serde_json::json!([network, prefix]))
                    .collect::<Vec<_>>();
                serde_json::json!([
                    public_key,
                    preshared_key,
                    allowed,
                    endpoint_host,
                    endpoint_port,
                    keepalive,
                    client_id
                ])
            })
            .collect::<Vec<_>>();
        let mut fields = serde_json::json!([
            private_key,
            self_ipv4,
            self_ipv6,
            dns,
            prefer_ipv6,
            mtu,
            peers
        ]);
        // Appended only when set so existing policies keep their history.
        if let Some(fields) = fields.as_array_mut() {
            if *allow_peer_access {
                fields.push(serde_json::json!(["allow-peer-access"]));
            }
            if let Some(port) = listen_port {
                fields.push(serde_json::json!(["listen-port", port]));
            }
        }
        super::history_digest(fields)
    }

    pub(crate) fn peers(&self) -> &[WireGuardPeerConfig] {
        &self.peers
    }

    /// Whether peers may open connections through this node, which also
    /// keeps the session running from profile load.
    pub(crate) fn peer_access(&self) -> bool {
        self.allow_peer_access
    }

    /// The policy that carries peer datagrams. A section with a listen-port
    /// always uses its own socket, so its underlying-proxy is ignored.
    pub(crate) fn transport_underlying<'a>(&self, underlying: Option<&'a str>) -> Option<&'a str> {
        let underlying = underlying.filter(|policy| *policy != "DIRECT");
        if self.listen_port.is_some() && underlying.is_some() {
            if !self
                .ignored_underlying_reported
                .swap(true, Ordering::Relaxed)
            {
                tracing::warn!("WireGuard listen-port ignores underlying-proxy");
            }
            return None;
        }
        underlying
    }

    pub(crate) fn uses_native_probe(&self) -> bool {
        self.dns_servers.is_empty()
    }

    /// Whether a peer routes `address` through a non-default `allowed-ips`
    /// entry, so the address belongs to the tunnel's private network.
    pub(crate) fn routes_private_address(&self, address: IpAddr) -> bool {
        self.peers.iter().any(|peer| {
            peer.allowed_ips
                .iter()
                .any(|allowed| allowed.prefix > 0 && allowed.contains(address))
        })
    }

    /// Whether `address` is this node's own tunnel address (`self-ip` or
    /// `self-ip-v6`).
    pub(crate) fn is_self_address(&self, address: IpAddr) -> bool {
        self.local_ip_for(address) == Some(address)
    }

    fn local_ip_for(&self, remote: IpAddr) -> Option<IpAddr> {
        match remote {
            IpAddr::V4(_) => self.self_ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.self_ipv6.map(IpAddr::V6),
        }
    }

    fn peer_for(&self, address: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .flat_map(|(peer, config)| {
                config
                    .allowed_ips
                    .iter()
                    .filter(move |allowed| allowed.contains(address))
                    .map(move |allowed| (peer, allowed.prefix))
            })
            .max_by_key(|(_, prefix)| *prefix)
            .map(|(peer, _)| peer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsServer {
    Address(SocketAddr),
    System,
}

impl fmt::Display for DnsServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(formatter),
            Self::System => formatter.write_str("system"),
        }
    }
}

/// Compile one Surge `[WireGuard name]` section into a runtime configuration.
pub fn config_from_profile(profile: &Profile, section_name: &str) -> Result<Arc<WireGuardConfig>> {
    let section = profile
        .sections_named("WireGuard")
        .find(|section| section.arg.as_deref() == Some(section_name))
        .with_context(|| format!("missing [WireGuard {section_name}]"))?;

    let mut private_key = None;
    let mut self_ipv4 = None;
    let mut self_ipv6 = None;
    let mut dns_servers = Vec::new();
    let mut prefer_ipv6 = false;
    let mut mtu = DEFAULT_MTU;
    let mut allow_peer_access = None;
    let mut listen_port = None;
    let mut peers = Vec::new();

    for entry in &section.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "private-key" => {
                set_once(
                    &mut private_key,
                    parse_key(value, "WireGuard private-key")?,
                    "private-key",
                )?;
            }
            "self-ip" => {
                let address = value
                    .trim()
                    .parse::<Ipv4Addr>()
                    .with_context(|| format!("invalid WireGuard self-ip `{value}`"))?;
                set_once(&mut self_ipv4, address, "self-ip")?;
            }
            "self-ip-v6" => {
                let address = value
                    .trim()
                    .parse::<Ipv6Addr>()
                    .with_context(|| format!("invalid WireGuard self-ip-v6 `{value}`"))?;
                set_once(&mut self_ipv6, address, "self-ip-v6")?;
            }
            "dns-server" => {
                for value in split_quoted_csv(value)? {
                    dns_servers.push(parse_dns_server(&value)?);
                }
            }
            "prefer-ipv6" => prefer_ipv6 = parse_bool(value, "prefer-ipv6")?,
            "mtu" => {
                mtu = value
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid WireGuard mtu `{value}`"))?;
                if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
                    bail!("WireGuard mtu must be between {MIN_MTU} and {MAX_MTU}, got {mtu}");
                }
            }
            "allow-peer-access" | "accept-incoming" => set_once(
                &mut allow_peer_access,
                parse_bool(value, "allow-peer-access")?,
                "allow-peer-access",
            )?,
            "listen-port" => set_once(&mut listen_port, parse_listen_port(value)?, "listen-port")?,
            "peer" => {
                for peer in split_peer_groups(value)? {
                    peers.push(parse_peer(&peer)?);
                }
            }
            other => bail!("unsupported [WireGuard {section_name}] key `{other}`"),
        }
    }

    let private_key = private_key.context("WireGuard section is missing private-key")?;
    if private_key == [0; 32] {
        bail!("WireGuard private-key must not be all zeroes");
    }
    if self_ipv4.is_none() && self_ipv6.is_none() {
        bail!("WireGuard section requires self-ip or self-ip-v6");
    }
    if peers.is_empty() {
        bail!("WireGuard section requires at least one peer");
    }
    if listen_port.is_some() {
        let mut keys = std::collections::HashSet::new();
        if !peers.iter().all(|peer| keys.insert(peer.public_key)) {
            bail!("WireGuard peers sharing a listen-port must have distinct public keys.");
        }
    } else if peers.iter().any(|peer| !peer.has_endpoint()) {
        bail!("A WireGuard peer without endpoint requires listen-port.");
    }
    // Listening for peers implies accepting their connections.
    let allow_peer_access = allow_peer_access.unwrap_or(false) || listen_port.is_some();
    for peer in &mut peers {
        peer.keepalive = match peer.keepalive {
            Some(0) => None,
            None if allow_peer_access => Some(PEER_ACCESS_KEEPALIVE),
            keepalive => keepalive,
        };
    }
    for server in &dns_servers {
        let DnsServer::Address(server) = server else {
            continue;
        };
        if match server.ip() {
            IpAddr::V4(_) => self_ipv4.is_none(),
            IpAddr::V6(_) => self_ipv6.is_none(),
        } {
            bail!(
                "WireGuard dns-server {} has no matching local tunnel address",
                server.ip()
            );
        }
        if !peers.iter().any(|peer| peer.allows(server.ip())) {
            bail!(
                "WireGuard dns-server {} is not covered by any peer allowed-ips route",
                server.ip()
            );
        }
    }

    let mut config = WireGuardConfig {
        private_key,
        self_ipv4,
        self_ipv6,
        dns_servers,
        prefer_ipv6,
        mtu,
        allow_peer_access,
        listen_port,
        peers,
        identity_digest: [0; 32],
        ignored_underlying_reported: Arc::default(),
    };
    config.identity_digest = config_digest(&config);
    Ok(Arc::new(config))
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<()> {
    if slot.replace(value).is_some() {
        bail!("duplicate WireGuard {name}");
    }
    Ok(())
}

fn parse_listen_port(value: &str) -> Result<u16> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .context("listen-port must be between 0 and 65535.")
}

fn parse_bool(value: &str, name: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => bail!("WireGuard {name} expects a Boolean, got `{value}`"),
    }
}

fn parse_key(value: &str, label: &str) -> Result<[u8; 32]> {
    let value = value.trim().trim_matches('"');
    let decoded = if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut bytes = [0; 32];
        for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let pair = std::str::from_utf8(pair).expect("ASCII hex pair");
            bytes[index] = u8::from_str_radix(pair, 16)
                .with_context(|| format!("invalid hexadecimal {label}"))?;
        }
        bytes.to_vec()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .with_context(|| format!("invalid Base64 {label}"))?
    };
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must decode to exactly 32 bytes"))
}

fn parse_dns_server(value: &str) -> Result<DnsServer> {
    let value = value.trim().trim_matches('"');
    if value.eq_ignore_ascii_case("system") {
        return Ok(DnsServer::System);
    }
    let address = if let Ok(address) = value.parse::<SocketAddr>() {
        address
    } else {
        SocketAddr::new(
            value
                .parse::<IpAddr>()
                .with_context(|| format!("invalid WireGuard dns-server `{value}`"))?,
            53,
        )
    };
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        bail!("WireGuard dns-server `{value}` must be a unicast address with a nonzero port");
    }
    Ok(DnsServer::Address(address))
}

fn split_quoted_csv(value: &str) -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                if !current.trim().is_empty() {
                    values.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    if quoted {
        bail!("unterminated quoted WireGuard value");
    }
    if !current.trim().is_empty() {
        values.push(current.trim().to_string());
    }
    Ok(values)
}

fn split_peer_groups(value: &str) -> Result<Vec<String>> {
    let mut groups = Vec::new();
    let mut start = None;
    let mut depth = 0u32;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '(' if !quoted => {
                if depth == 0 {
                    start = Some(index + 1);
                }
                depth += 1;
            }
            ')' if !quoted => {
                if depth == 0 {
                    bail!("WireGuard peer has an unmatched closing parenthesis");
                }
                depth -= 1;
                if depth == 0 {
                    let start = start.take().expect("peer group start");
                    groups.push(value[start..index].trim().to_string());
                }
            }
            _ => {}
        }
    }
    if quoted || depth != 0 {
        bail!("WireGuard peer definition is unterminated");
    }
    if groups.is_empty() || value.replace(',', "").trim().is_empty() {
        bail!("WireGuard peer definition must be parenthesized");
    }
    let mut outside = String::new();
    let mut depth = 0u32;
    let mut quoted = false;
    for character in value.chars() {
        match character {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if depth == 0 && !quoted => {}
            character if depth == 0 && !character.is_whitespace() => outside.push(character),
            _ => {}
        }
    }
    if !outside.is_empty() {
        bail!("unexpected text outside WireGuard peer parentheses: `{outside}`");
    }
    Ok(groups)
}

fn parse_peer(value: &str) -> Result<WireGuardPeerConfig> {
    let synthetic = format!("wireguard,{value}");
    let parsed = crate::profile::parse_proxy_body(&synthetic).map_err(anyhow::Error::msg)?;
    if !parsed.positional.is_empty() {
        bail!("WireGuard peer contains an unkeyed value; quote comma-separated allowed-ips");
    }
    for key in parsed.params.keys() {
        if ![
            "public-key",
            "preshared-key",
            "allowed-ips",
            "endpoint",
            "keepalive",
            "client-id",
        ]
        .iter()
        .any(|allowed| key.eq_ignore_ascii_case(allowed))
        {
            bail!("unsupported WireGuard peer field `{key}`");
        }
    }
    let param = |name: &str| {
        parsed
            .params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    let public_key = parse_key(
        param("public-key").context("WireGuard peer is missing public-key")?,
        "WireGuard peer public-key",
    )?;
    if public_key == [0; 32] {
        bail!("WireGuard peer public-key must not be all zeroes");
    }
    let preshared_key = param("preshared-key")
        .map(|value| parse_key(value, "WireGuard peer preshared-key"))
        .transpose()?;
    let allowed_ips =
        split_quoted_csv(param("allowed-ips").context("WireGuard peer is missing allowed-ips")?)?
            .into_iter()
            .map(|value| AllowedIp::parse(&value))
            .collect::<Result<Vec<_>>>()?;
    if allowed_ips.is_empty() {
        bail!("WireGuard peer allowed-ips must not be empty");
    }
    // Whether a peer may omit it depends on the section's listen-port.
    let (endpoint_host, endpoint_port) = param("endpoint")
        .map(parse_endpoint)
        .transpose()?
        .unwrap_or_default();
    let keepalive = param("keepalive")
        .map(|value| {
            value
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid WireGuard peer keepalive `{value}`"))
        })
        .transpose()?;
    let client_id = param("client-id").map(parse_client_id).transpose()?;
    Ok(WireGuardPeerConfig {
        public_key,
        preshared_key,
        allowed_ips,
        endpoint_host,
        endpoint_port,
        keepalive,
        client_id,
    })
}

fn parse_endpoint(value: &str) -> Result<(String, u16)> {
    let value = value.trim().trim_matches('"');
    if let Ok(address) = value.parse::<SocketAddr>() {
        if address.port() == 0 {
            bail!("WireGuard peer endpoint port must not be zero");
        }
        return Ok((address.ip().to_string(), address.port()));
    }
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("WireGuard peer endpoint `{value}` must include a port"))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.contains(':') {
        bail!("invalid WireGuard peer endpoint host `{host}`");
    }
    let port = port
        .trim()
        .parse::<u16>()
        .with_context(|| format!("invalid WireGuard peer endpoint port `{port}`"))?;
    if port == 0 {
        bail!("WireGuard peer endpoint port must not be zero");
    }
    Ok((host.to_string(), port))
}

fn parse_client_id(value: &str) -> Result<[u8; 3]> {
    let value = value.trim().trim_matches('"');
    if value.contains('/') {
        let values = value
            .split('/')
            .map(|part| {
                part.parse::<u8>()
                    .with_context(|| format!("invalid WireGuard peer client-id `{value}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        return values
            .try_into()
            .map_err(|_| anyhow::anyhow!("WireGuard peer client-id requires three decimal bytes"));
    }
    let hex = value.strip_prefix("0x").unwrap_or(value);
    if hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut output = [0; 3];
        for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            output[index] =
                u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII client-id hex"), 16)?;
        }
        return Ok(output);
    }
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .with_context(|| format!("invalid WireGuard peer client-id `{value}`"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard peer client-id Base64 must decode to three bytes"))
}

/// Digest of the parsed section settings that identify a session.
fn config_digest(config: &WireGuardConfig) -> [u8; 32] {
    let WireGuardConfig {
        private_key,
        self_ipv4,
        self_ipv6,
        dns_servers,
        prefer_ipv6,
        mtu,
        allow_peer_access,
        listen_port,
        peers,
        ..
    } = config;
    let (prefer_ipv6, allow_peer_access) = (*prefer_ipv6, *allow_peer_access);
    let mut digest = blake3::Hasher::new();
    digest.update(private_key);
    digest.update(self_ipv4.map_or([0; 4], |ip| ip.octets()).as_slice());
    digest.update(self_ipv6.map_or([0; 16], |ip| ip.octets()).as_slice());
    digest.update(&[u8::from(prefer_ipv6)]);
    digest.update(&mtu.to_le_bytes());
    if allow_peer_access {
        digest.update(b"allow-peer-access\0");
    }
    if let Some(port) = listen_port {
        digest.update(b"listen-port\0");
        digest.update(&port.to_le_bytes());
    }
    for server in dns_servers {
        digest.update(format!("{server:?}\0").as_bytes());
    }
    for peer in peers {
        digest.update(&peer.public_key);
        digest.update(peer.preshared_key.as_ref().map_or(&[0; 32], |key| key));
        digest.update(peer.endpoint_host.as_bytes());
        digest.update(&peer.endpoint_port.to_le_bytes());
        digest.update(&peer.keepalive.unwrap_or(0).to_le_bytes());
        digest.update(&peer.client_id.unwrap_or([0; 3]));
        for allowed in &peer.allowed_ips {
            digest.update(format!("{allowed:?}\0").as_bytes());
        }
    }
    *digest.finalize().as_bytes()
}

pub(crate) enum PeerTransport {
    Direct {
        socket: Arc<UdpSocket>,
        resolver: Option<Arc<DnsResolver>>,
        metrics: Arc<RuntimeMetrics>,
    },
    Policy(PolicyDatagram),
    /// The section's shared listen socket, with the peer's configured
    /// address when it has one.
    Listen {
        endpoint: Arc<listen::ListenEndpoint>,
        address: Option<SocketAddr>,
        metrics: Arc<RuntimeMetrics>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireGuardRuntimeStatus {
    pub state: String,
    pub transport: String,
    pub local_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub active_tcp: usize,
    pub active_udp: usize,
    pub peers: Vec<WireGuardPeerStatus>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireGuardPeerStatus {
    pub endpoint: String,
    pub transport: String,
    pub transport_endpoint: Option<String>,
    pub allowed_ip_routes: usize,
    pub handshake_state: String,
    pub last_handshake_age_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug)]
struct WireGuardSessionRuntime {
    peers: Vec<WireGuardPeerRuntime>,
    error: Option<String>,
}

#[derive(Debug)]
struct WireGuardPeerRuntime {
    transport: String,
    transport_endpoint: Option<String>,
    handshake_started: Option<Instant>,
    last_handshake: Option<Instant>,
    error: Option<String>,
}

fn bounded_status_error(error: &str) -> String {
    error.chars().take(MAX_STATUS_ERROR_CHARS).collect()
}

fn configured_peer_endpoint(peer: &WireGuardPeerConfig) -> String {
    if !peer.has_endpoint() {
        "dynamic".into()
    } else if peer.endpoint_host.contains(':')
        && peer.endpoint_host.parse::<Ipv6Addr>().is_ok()
        && !peer.endpoint_host.starts_with('[')
    {
        format!("[{}]:{}", peer.endpoint_host, peer.endpoint_port)
    } else {
        format!("{}:{}", peer.endpoint_host, peer.endpoint_port)
    }
}

pub(crate) async fn prepare_direct_transports(
    config: &WireGuardConfig,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<RuntimeMetrics>,
) -> Result<Vec<PeerTransport>> {
    if let Some(port) = config.listen_port {
        return prepare_listen_transports(config, port, resolver, metrics).await;
    }
    let mut transports = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        let addresses = resolve_endpoint_addresses(peer, resolver.as_deref(), false).await?;
        let socket = connect_direct_endpoint(peer, &addresses).await?;
        transports.push(PeerTransport::Direct {
            socket,
            resolver: resolver.clone(),
            metrics: Arc::clone(&metrics),
        });
    }
    Ok(transports)
}

async fn prepare_listen_transports(
    config: &WireGuardConfig,
    port: u16,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<RuntimeMetrics>,
) -> Result<Vec<PeerTransport>> {
    let endpoint = listen::ListenEndpoint::bind(port, metrics.udp_traffic_context()).await?;
    let local = endpoint.local_addr()?;
    let mut transports = Vec::with_capacity(config.peers.len());
    for (index, peer) in config.peers.iter().enumerate() {
        let address = if peer.has_endpoint() {
            // The peer can still connect in, so an unresolved endpoint only
            // delays this node's first handshake.
            match resolve_endpoint_addresses(peer, resolver.as_deref(), false).await {
                Ok(addresses) => listen::reachable_address(local, &addresses),
                Err(error) => {
                    tracing::warn!(peer = index, error = %format_args!("{error:#}"), "failed to resolve WireGuard peer endpoint");
                    None
                }
            }
        } else {
            None
        };
        transports.push(PeerTransport::Listen {
            endpoint: Arc::clone(&endpoint),
            address,
            metrics: Arc::clone(&metrics),
        });
    }
    Ok(transports)
}

async fn connect_direct_endpoint(
    peer: &WireGuardPeerConfig,
    addresses: &[SocketAddr],
) -> Result<Arc<UdpSocket>> {
    let mut last_error = None;
    for address in addresses {
        let bind = if address.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        match UdpSocket::bind(bind).await {
            Ok(socket) => match socket.connect(address).await {
                Ok(()) => return Ok(Arc::new(socket)),
                Err(error) => last_error = Some(error),
            },
            Err(error) => last_error = Some(error),
        }
    }
    bail!(
        "connect WireGuard endpoint {}:{}{}",
        peer.endpoint_host,
        peer.endpoint_port,
        last_error
            .as_ref()
            .map(|error| format!(": {error}"))
            .unwrap_or_default()
    )
}

async fn resolve_endpoint_addresses(
    peer: &WireGuardPeerConfig,
    resolver: Option<&DnsResolver>,
    fresh: bool,
) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = peer.endpoint_host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, peer.endpoint_port)]);
    }
    let mut addresses = if let Some(resolver) = resolver {
        let resolved = if fresh {
            resolver.resolve_fresh(&peer.endpoint_host).await
        } else {
            resolver.resolve_proxy_server(&peer.endpoint_host).await
        };
        resolved
            .into_iter()
            .map(|address| SocketAddr::new(address, peer.endpoint_port))
            .collect::<Vec<_>>()
    } else {
        tokio::net::lookup_host((peer.endpoint_host.as_str(), peer.endpoint_port))
            .await
            .with_context(|| {
                format!(
                    "resolve WireGuard endpoint {}:{}",
                    peer.endpoint_host, peer.endpoint_port
                )
            })?
            .collect::<Vec<_>>()
    };
    addresses.sort();
    addresses.dedup();
    addresses.truncate(MAX_ENDPOINT_ADDRESSES);
    if addresses.is_empty() {
        bail!(
            "WireGuard endpoint {}:{} resolved to no addresses",
            peer.endpoint_host,
            peer.endpoint_port
        );
    }
    Ok(addresses)
}

fn endpoint_refresh_interval() -> Duration {
    #[cfg(feature = "interop-wireguard")]
    if let Some(milliseconds) = std::env::var_os("SPIKE_INTEROP_WIREGUARD_REFRESH_MS")
        .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
        .filter(|milliseconds| *milliseconds > 0)
    {
        return Duration::from_millis(milliseconds);
    }
    ENDPOINT_REFRESH_INTERVAL
}

enum PeerEvent {
    /// `source` is set when the transport can follow the peer to a new
    /// address.
    Packet {
        peer: usize,
        packet: Vec<u8>,
        source: Option<SocketAddr>,
    },
    Error {
        peer: usize,
        reason: String,
    },
}

enum PeerOutgoing {
    Packet(Vec<u8>),
    /// The peer's tunnel authenticated a packet from this address.
    Learn(SocketAddr),
    /// Carry later datagrams over a reopened underlying-policy transport.
    Transport(Box<PolicyDatagram>),
}

enum DriverCommand {
    Probe {
        started: Instant,
        response: oneshot::Sender<std::result::Result<u64, String>>,
    },
}

struct PendingProbe {
    started: Instant,
    response: oneshot::Sender<std::result::Result<u64, String>>,
}

/// The channels and status slot a per-peer transport worker owns.
struct PeerWorker {
    peer: usize,
    outgoing: mpsc::Receiver<PeerOutgoing>,
    incoming: mpsc::Sender<PeerEvent>,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
}

async fn run_direct_peer(
    worker: PeerWorker,
    config: WireGuardPeerConfig,
    mut socket: Arc<UdpSocket>,
    resolver: EndpointResolver,
    metrics: Arc<RuntimeMetrics>,
) {
    let PeerWorker {
        peer,
        mut outgoing,
        incoming,
        runtime,
    } = worker;
    let mut metered = metrics.meter_udp_socket(&socket);
    let mut buffer = vec![0; 65_535];
    let refresh_enabled = config.endpoint_host.parse::<IpAddr>().is_err();
    let refresh_interval = endpoint_refresh_interval();
    let mut refresh = tokio::time::interval_at(
        tokio::time::Instant::now() + refresh_interval,
        refresh_interval,
    );
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            packet = outgoing.recv() => {
                let Some(packet) = packet else {
                    return;
                };
                let PeerOutgoing::Packet(packet) = packet else {
                    continue;
                };
                if let Err(error) = send_direct_peer_packet(&metered, &packet).await {
                    record_peer_error(&runtime, peer, &error.to_string());
                    let _ = incoming.send(PeerEvent::Error {
                        peer,
                        reason: format!("send WireGuard endpoint datagram: {error}"),
                    }).await;
                    return;
                }
            }
            received = metered.recv(&mut buffer) => {
                match received {
                    Ok(length) => {
                        if incoming.send(PeerEvent::Packet {
                            peer,
                            packet: buffer[..length].to_vec(),
                            source: None,
                        }).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &error.to_string());
                        let _ = incoming.send(PeerEvent::Error {
                            peer,
                            reason: format!("receive WireGuard endpoint datagram: {error}"),
                        }).await;
                        return;
                    }
                }
            }
            _ = refresh.tick(), if refresh_enabled => {
                let resolver = resolver.load_full();
                match resolve_endpoint_addresses(&config, resolver.as_deref(), true).await {
                    Ok(addresses) => {
                        let current = socket.peer_addr().ok();
                        if current.is_none_or(|current| !addresses.contains(&current)) {
                            match connect_direct_endpoint(&config, &addresses).await {
                                Ok(refreshed) => {
                                    let updated = refreshed.peer_addr().ok();
                                    tracing::info!(peer, ?current, ?updated, "updated WireGuard endpoint transport");
                                    socket = refreshed;
                                    metered = metrics.meter_udp_socket(&socket);
                                    let mut status = runtime
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    if let Some(status) = status.peers.get_mut(peer) {
                                        status.transport_endpoint = updated.map(|value| value.to_string());
                                        status.error = None;
                                    }
                                }
                                Err(error) => {
                                    record_peer_error(&runtime, peer, &format!("{error:#}"));
                                    tracing::warn!(peer, error = %format_args!("{error:#}"), "failed to rebuild refreshed WireGuard endpoint transport");
                                }
                            }
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        tracing::warn!(peer, error = %format_args!("{error:#}"), "failed to refresh WireGuard endpoint");
                    }
                }
            }
        }
    }
}

fn is_handshake_packet(packet: &[u8]) -> bool {
    matches!(packet.first(), Some(1..=3))
}

fn packet_diagnostics(packet: &[u8]) -> (Option<u32>, Option<u32>, Option<u64>) {
    let message_type = packet
        .get(..4)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_le_bytes);
    let receiver_index = packet
        .get(4..8)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_le_bytes);
    let counter = packet
        .get(8..16)
        .and_then(|value| <[u8; 8]>::try_from(value).ok())
        .map(u64::from_le_bytes);
    (message_type, receiver_index, counter)
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
))]
async fn send_direct_peer_packet(
    socket: &MeteredUdpSocket<'_>,
    packet: &[u8],
) -> io::Result<usize> {
    if !is_handshake_packet(packet) {
        return socket.send(packet).await;
    }
    let physical = socket.physical_socket();
    let ipv6 = physical.peer_addr()?.is_ipv6();
    let previous = if ipv6 {
        physical.tclass_v6()?
    } else {
        physical.tos_v4()?
    };
    if ipv6 {
        physical.set_tclass_v6(HANDSHAKE_TRAFFIC_CLASS)?;
    } else {
        physical.set_tos_v4(HANDSHAKE_TRAFFIC_CLASS)?;
    }
    let sent = socket.send(packet).await;
    let restored = if ipv6 {
        physical.set_tclass_v6(previous)
    } else {
        physical.set_tos_v4(previous)
    };
    match (sent, restored) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(io::Error::new(
            error.kind(),
            format!("restore WireGuard endpoint traffic class: {error}"),
        )),
        (Ok(sent), Ok(())) => Ok(sent),
    }
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
)))]
async fn send_direct_peer_packet(
    socket: &MeteredUdpSocket<'_>,
    packet: &[u8],
) -> io::Result<usize> {
    socket.send(packet).await
}

async fn run_policy_peer(
    worker: PeerWorker,
    endpoint_host: String,
    endpoint_port: u16,
    mut datagram: PolicyDatagram,
) {
    let PeerWorker {
        peer,
        mut outgoing,
        incoming,
        runtime,
    } = worker;
    loop {
        tokio::select! {
            packet = outgoing.recv() => {
                let Some(packet) = packet else {
                    return;
                };
                let packet = match packet {
                    PeerOutgoing::Packet(packet) => packet,
                    PeerOutgoing::Transport(replacement) => {
                        datagram = *replacement;
                        tracing::debug!(peer, "replaced WireGuard underlying transport");
                        continue;
                    }
                    PeerOutgoing::Learn(_) => continue,
                };
                if let Err(error) = datagram
                    .send(endpoint_host.clone(), endpoint_port, packet)
                    .await
                {
                    record_peer_error(&runtime, peer, &format!("{error:#}"));
                    let _ = incoming.send(PeerEvent::Error {
                        peer,
                        reason: format!("send WireGuard underlying datagram: {error:#}"),
                    }).await;
                    return;
                }
            }
            received = datagram.recv() => {
                match received {
                    Ok((reply_host, reply_port, packet)) => {
                        if reply_port != endpoint_port {
                            tracing::debug!(
                                peer,
                                %reply_host,
                                reply_port,
                                endpoint_port,
                                "dropping WireGuard datagram for a different peer endpoint"
                            );
                            continue;
                        }
                        if incoming.send(PeerEvent::Packet { peer, packet, source: None }).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        let _ = incoming.send(PeerEvent::Error {
                            peer,
                            reason: format!("receive WireGuard underlying datagram: {error:#}"),
                        }).await;
                        return;
                    }
                }
            }
        }
    }
}

/// Whether the first result of decapsulating a datagram shows that it came
/// from the configured peer. Cookie replies are sent without authenticating
/// the initiation, so they prove nothing.
fn proves_peer(result: &OwnedTunnResult, is_data: bool) -> bool {
    match result {
        OwnedTunnResult::Network(packet) => packet.first() != Some(&3),
        OwnedTunnResult::Tunnel(_, _) => true,
        OwnedTunnResult::Done => is_data,
        OwnedTunnResult::Error(_) => false,
    }
}

fn record_peer_error(runtime: &Arc<Mutex<WireGuardSessionRuntime>>, peer: usize, error: &str) {
    let mut runtime = runtime
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(peer) = runtime.peers.get_mut(peer) {
        peer.error = Some(bounded_status_error(error));
    }
}

struct TunnelPeer {
    config: WireGuardPeerConfig,
    tunnel: Tunn,
}

enum OwnedTunnResult {
    Done,
    Network(Vec<u8>),
    Tunnel(Vec<u8>, IpAddr),
    Error(String),
}

fn own_tunn_result(result: TunnResult<'_>) -> OwnedTunnResult {
    match result {
        TunnResult::Done => OwnedTunnResult::Done,
        TunnResult::Err(error) => OwnedTunnResult::Error(format!("{error:?}")),
        TunnResult::WriteToNetwork(packet) => OwnedTunnResult::Network(packet.to_vec()),
        TunnResult::WriteToTunnelV4(packet, source) => {
            OwnedTunnResult::Tunnel(packet.to_vec(), IpAddr::V4(source))
        }
        TunnResult::WriteToTunnelV6(packet, source) => {
            OwnedTunnResult::Tunnel(packet.to_vec(), IpAddr::V6(source))
        }
    }
}

/// Apply the userspace tunnel's ECN policy to an emitted IP packet.
///
/// The embedded smoltcp stack currently does not negotiate TCP ECN, so its
/// locally generated packets are normally Not-ECT. This still matters for raw
/// UDP packets and for future stack support: `auto`/`off` clear only the two
/// ECN bits while preserving DSCP, and explicit `on` preserves the markings.
fn normalize_layer3_ecn(mut packet: bytes::Bytes, mode: EcnMode) -> bytes::Bytes {
    if mode.enables_layer3() || packet.is_empty() {
        return packet;
    }

    let has_ecn = match packet[0] >> 4 {
        4 => packet.get(1).is_some_and(|tos| tos & 0b11 != 0),
        6 => packet.get(1).is_some_and(|class| class & 0b0011_0000 != 0),
        _ => false,
    };
    if !has_ecn {
        return packet;
    }

    let mut owned = packet.to_vec();
    match owned[0] >> 4 {
        4 if owned.len() >= 20 => {
            let old_tos = owned[1];
            let new_tos = old_tos & !0b11;
            if old_tos != new_tos {
                owned[1] = new_tos;
                // Changing the TOS byte changes the IPv4 header checksum by
                // exactly the same one's-complement delta.
                let old_word = u16::from_be_bytes([owned[0], old_tos]);
                let new_word = u16::from_be_bytes([owned[0], new_tos]);
                let checksum = u16::from_be_bytes([owned[10], owned[11]]);
                let sum = u32::from(!checksum) + u32::from(!old_word) + u32::from(new_word);
                let folded = (sum & 0xffff) + (sum >> 16);
                let folded = (folded & 0xffff) + (folded >> 16);
                owned[10..12].copy_from_slice(&(!(folded as u16)).to_be_bytes());
            }
        }
        6 if owned.len() >= 40 => {
            // IPv6 traffic class spans the low nibble of byte 0 and the high
            // nibble of byte 1. Its two ECN bits are bits 5 and 4 of byte 1.
            owned[1] &= 0b1100_1111;
        }
        _ => return packet,
    }
    packet = bytes::Bytes::from(owned);
    packet
}

fn fragment_inner_packet(
    packet: &[u8],
    mtu: usize,
    ipv6_identification: &AtomicU32,
) -> Result<Vec<Vec<u8>>> {
    if packet.len() <= mtu {
        return Ok(vec![packet.to_vec()]);
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => fragment_ipv4_packet(packet, mtu),
        Some(6) => fragment_ipv6_packet(
            packet,
            mtu,
            ipv6_identification.fetch_add(1, Ordering::Relaxed),
        ),
        _ => bail!("WireGuard netstack emitted a non-IP packet"),
    }
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = match chunk {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => 0,
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn fragment_ipv4_packet(packet: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        bail!("cannot fragment a non-IPv4 packet");
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        bail!("cannot fragment an IPv4 packet with an invalid header");
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        bail!("cannot fragment an IPv4 packet with an invalid total length");
    }
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_offset & 0x3fff != 0 {
        bail!("cannot re-fragment an already fragmented IPv4 packet");
    }
    let fragment_payload_len = (mtu.saturating_sub(header_len) / 8) * 8;
    if fragment_payload_len == 0 {
        bail!("WireGuard MTU {mtu} is too small for IPv4 fragmentation");
    }
    let payload = &packet[header_len..total_len];
    let mut fragments = Vec::with_capacity(payload.len().div_ceil(fragment_payload_len));
    for (index, chunk) in payload.chunks(fragment_payload_len).enumerate() {
        let offset = index * fragment_payload_len;
        let more_fragments = offset + chunk.len() < payload.len();
        let fragment_len = header_len + chunk.len();
        let mut fragment = Vec::with_capacity(fragment_len);
        fragment.extend_from_slice(&packet[..header_len]);
        fragment.extend_from_slice(chunk);
        fragment[2..4].copy_from_slice(
            &u16::try_from(fragment_len)
                .context("IPv4 fragment length overflow")?
                .to_be_bytes(),
        );
        let offset_units = u16::try_from(offset / 8).context("IPv4 fragment offset overflow")?;
        let flags_and_offset = (if more_fragments { 0x2000 } else { 0 }) | offset_units;
        fragment[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment[10..12].fill(0);
        let checksum = ipv4_header_checksum(&fragment[..header_len]);
        fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
        fragments.push(fragment);
    }
    Ok(fragments)
}

fn fragment_ipv6_packet(packet: &[u8], mtu: usize, identification: u32) -> Result<Vec<Vec<u8>>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        bail!("cannot fragment a non-IPv6 packet");
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if packet.len() != 40 + payload_len {
        bail!("cannot fragment an IPv6 packet with an invalid payload length");
    }
    let next_header = packet[6];
    if next_header == 44 {
        bail!("cannot re-fragment an already fragmented IPv6 packet");
    }
    // smoltcp emits a bare IPv6 header plus transport; treat everything after
    // the fixed header as fragmentable payload.
    let fragment_payload_len = (mtu.saturating_sub(48) / 8) * 8;
    if fragment_payload_len == 0 {
        bail!("WireGuard MTU {mtu} is too small for IPv6 fragmentation");
    }
    let fragmentable = &packet[40..];
    let mut fragments = Vec::with_capacity(fragmentable.len().div_ceil(fragment_payload_len));
    for (index, chunk) in fragmentable.chunks(fragment_payload_len).enumerate() {
        let offset = index * fragment_payload_len;
        let more_fragments = offset + chunk.len() < fragmentable.len();
        let mut fragment = Vec::with_capacity(48 + chunk.len());
        fragment.extend_from_slice(&packet[..40]);
        fragment[6] = 44;
        fragment.extend_from_slice(&[
            next_header,
            0,
            0,
            0,
            identification.to_be_bytes()[0],
            identification.to_be_bytes()[1],
            identification.to_be_bytes()[2],
            identification.to_be_bytes()[3],
        ]);
        let flags_and_offset =
            u16::try_from(offset / 8).context("IPv6 fragment offset overflow")? << 3
                | u16::from(more_fragments);
        fragment[42..44].copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment.extend_from_slice(chunk);
        let payload_len =
            u16::try_from(fragment.len() - 40).context("IPv6 fragment length overflow")?;
        fragment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        fragments.push(fragment);
    }
    Ok(fragments)
}

async fn send_peer_packet(
    peer: usize,
    mut packet: Vec<u8>,
    peers: &[TunnelPeer],
    transports: &[mpsc::Sender<PeerOutgoing>],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
) -> Result<()> {
    if packet.first() == Some(&1) {
        let mut runtime = runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(peer) = runtime.peers.get_mut(peer) {
            peer.handshake_started = Some(Instant::now());
        }
    }
    if let Some(client_id) = peers[peer].config.client_id {
        if packet.len() < 4 {
            bail!("WireGuard produced a packet shorter than its message header");
        }
        packet[1..4].copy_from_slice(&client_id);
    }
    transports[peer]
        .send(PeerOutgoing::Packet(packet))
        .await
        .map_err(|_| anyhow::anyhow!("WireGuard peer transport {peer} stopped"))
}

/// Encrypt one inner packet for the peer whose allowed-ips cover its
/// destination.
async fn send_inner_packet(
    packet: Bytes,
    config: &WireGuardConfig,
    peers: &mut [TunnelPeer],
    transports: &[mpsc::Sender<PeerOutgoing>],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
    ecn: EcnMode,
    ipv6_identification: &AtomicU32,
) -> Result<()> {
    let packet = normalize_layer3_ecn(packet, ecn);
    let destination =
        Tunn::dst_address(&packet).context("WireGuard netstack emitted a malformed IP packet")?;
    let peer = config
        .peer_for(destination)
        .with_context(|| format!("no WireGuard peer allowed-ips route for {destination}"))?;
    for fragment in fragment_inner_packet(&packet, config.mtu, ipv6_identification)? {
        let mut output = vec![0; fragment.len().saturating_add(256).max(2048)];
        match own_tunn_result(peers[peer].tunnel.encapsulate(&fragment, &mut output)) {
            OwnedTunnResult::Network(packet) => {
                send_peer_packet(peer, packet, peers, transports, runtime).await?;
            }
            OwnedTunnResult::Done => {}
            OwnedTunnResult::Error(error) => {
                bail!("WireGuard encapsulation failed for peer {peer}: {error}");
            }
            OwnedTunnResult::Tunnel(_, _) => {
                bail!("WireGuard encapsulation returned an inbound tunnel packet");
            }
        }
    }
    Ok(())
}

/// The packet and command channels the tunnel driver multiplexes.
struct DriverIo {
    pipe: WakingPipe,
    peer_transports: Vec<mpsc::Sender<PeerOutgoing>>,
    peer_events: mpsc::Receiver<PeerEvent>,
    commands: mpsc::Receiver<DriverCommand>,
    inbound: Option<(inbound::PeerInbound, inbound::PeerInboundEgress)>,
}

async fn run_wireguard_driver(
    config: Arc<WireGuardConfig>,
    mut peers: Vec<TunnelPeer>,
    io: DriverIo,
    healthy: Arc<AtomicBool>,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
    ecn: EcnMode,
) {
    let DriverIo {
        mut pipe,
        peer_transports,
        mut peer_events,
        mut commands,
        inbound,
    } = io;
    let (mut inbound, mut inbound_egress) = inbound.unzip();
    let mut timer = tokio::time::interval(TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending_probes: Vec<PendingProbe> = Vec::new();
    let mut learned: Vec<Option<SocketAddr>> = vec![None; peers.len()];
    let ipv6_identification = AtomicU32::new(1);
    let result = async {
        loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else {
                        return Ok(());
                    };
                    match command {
                        DriverCommand::Probe { started, response } => {
                            let mut sent = 0usize;
                            let mut failures = Vec::new();
                            for peer in 0..peers.len() {
                                let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                                match own_tunn_result(
                                    peers[peer]
                                        .tunnel
                                        .format_handshake_initiation(&mut output, true),
                                ) {
                                    OwnedTunnResult::Network(packet) => {
                                        match send_peer_packet(
                                            peer,
                                            packet,
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )
                                        .await
                                        {
                                            Ok(()) => sent += 1,
                                            Err(error) => failures.push(format!(
                                                "peer {peer}: {error:#}"
                                            )),
                                        }
                                    }
                                    OwnedTunnResult::Done => failures.push(format!(
                                        "peer {peer}: handshake initiation produced no packet"
                                    )),
                                    OwnedTunnResult::Error(error) => failures.push(format!(
                                        "peer {peer}: {error}"
                                    )),
                                    OwnedTunnResult::Tunnel(_, _) => failures.push(format!(
                                        "peer {peer}: handshake initiation returned tunnel data"
                                    )),
                                }
                            }
                            if sent == 0 {
                                let _ = response.send(Err(format!(
                                    "WireGuard could not start a peer handshake: {}",
                                    failures.join("; ")
                                )));
                            } else {
                                pending_probes.retain(|probe| !probe.response.is_closed());
                                pending_probes.push(PendingProbe { started, response });
                            }
                        }
                    }
                }
                packet = pipe.rx.recv_async() => {
                    let Some(packet) = packet else {
                        return Ok(());
                    };
                    if let Some(inbound) = inbound.as_mut() {
                        inbound.observe_outgoing(&packet, Instant::now());
                    }
                    send_inner_packet(
                        packet,
                        &config,
                        &mut peers,
                        &peer_transports,
                        &runtime,
                        ecn,
                        &ipv6_identification,
                    )
                    .await?;
                }
                packet = async {
                    match inbound_egress.as_mut() {
                        Some(egress) => egress.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(packet) = packet else {
                        tracing::warn!("WireGuard peer access stopped");
                        inbound = None;
                        inbound_egress = None;
                        continue;
                    };
                    // A peer that went away must not stop the session.
                    if let Err(error) = send_inner_packet(
                        packet,
                        &config,
                        &mut peers,
                        &peer_transports,
                        &runtime,
                        ecn,
                        &ipv6_identification,
                    )
                    .await
                    {
                        tracing::debug!(error = %format_args!("{error:#}"), "dropping WireGuard peer access reply");
                    }
                }
                event = peer_events.recv() => {
                    let Some(event) = event else {
                        bail!("all WireGuard peer transports stopped");
                    };
                    match event {
                        PeerEvent::Error { peer, reason } => {
                            bail!("WireGuard peer {peer} transport failed: {reason}");
                        }
                        PeerEvent::Packet { peer, mut packet, source } => {
                            let is_handshake_response = packet.first() == Some(&2);
                            let is_data = packet.first() == Some(&4);
                            let (message_type, receiver_index, counter) =
                                packet_diagnostics(&packet);
                            if peers[peer].config.client_id.is_some() && packet.len() >= 4 {
                                packet[1..4].fill(0);
                            }
                            let mut input = packet.as_slice();
                            let mut accepted_handshake = false;
                            loop {
                                let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                                let first = !input.is_empty();
                                let result = own_tunn_result(
                                    peers[peer].tunnel.decapsulate(None, input, &mut output),
                                );
                                input = &[];
                                // Learn before replying so a handshake response
                                // reaches a peer that connected from a new address.
                                if first
                                    && let Some(source) = source
                                    && learned[peer] != Some(source)
                                    && proves_peer(&result, is_data)
                                {
                                    learned[peer] = Some(source);
                                    peer_transports[peer]
                                        .send(PeerOutgoing::Learn(source))
                                        .await
                                        .map_err(|_| anyhow::anyhow!("WireGuard peer transport {peer} stopped"))?;
                                }
                                match result {
                                    OwnedTunnResult::Done => break,
                                    OwnedTunnResult::Network(packet) => {
                                        send_peer_packet(
                                            peer,
                                            packet,
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )
                                        .await?;
                                        accepted_handshake |= is_handshake_response;
                                    }
                                    OwnedTunnResult::Tunnel(packet, source) => {
                                        if peers[peer].config.allows(source) {
                                            let packet = normalize_layer3_ecn(
                                                bytes::Bytes::from(packet),
                                                ecn,
                                            );
                                            let packet = match inbound.as_mut() {
                                                Some(inbound) => inbound.accept(packet, Instant::now()),
                                                None => Some(packet),
                                            };
                                            if let Some(packet) = packet {
                                                pipe.tx.send_async(&packet).await;
                                            }
                                        } else {
                                            tracing::warn!(peer, %source, "dropping WireGuard packet outside peer allowed-ips");
                                        }
                                    }
                                    OwnedTunnResult::Error(error) => {
                                        tracing::debug!(
                                            peer,
                                            ?message_type,
                                            ?receiver_index,
                                            ?counter,
                                            %error,
                                            "dropping invalid WireGuard datagram"
                                        );
                                        break;
                                    }
                                }
                            }
                            if accepted_handshake {
                                let mut status = runtime
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if let Some(status) = status.peers.get_mut(peer) {
                                    status.last_handshake = Some(Instant::now());
                                    status.handshake_started = None;
                                    status.error = None;
                                }
                                drop(status);
                                for probe in pending_probes.drain(..) {
                                    let latency_ms = probe
                                        .started
                                        .elapsed()
                                        .as_millis()
                                        .max(1)
                                        .min(u128::from(u64::MAX))
                                        as u64;
                                    let _ = probe.response.send(Ok(latency_ms));
                                }
                            }
                        }
                    }
                }
                _ = timer.tick() => {
                    pending_probes.retain(|probe| !probe.response.is_closed());
                    for peer in 0..peers.len() {
                        let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                        let result = peers[peer].tunnel.update_timers(&mut output);
                        match own_tunn_result(result) {
                            OwnedTunnResult::Network(packet) => {
                                send_peer_packet(
                                    peer,
                                    packet,
                                    &peers,
                                    &peer_transports,
                                    &runtime,
                                )
                                .await?;
                            }
                            OwnedTunnResult::Done => {}
                            OwnedTunnResult::Error(error) => {
                                tracing::trace!(peer, %error, "WireGuard timer event");
                            }
                            OwnedTunnResult::Tunnel(_, _) => {
                                bail!("WireGuard timer returned an inbound tunnel packet");
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        healthy.store(false, Ordering::Release);
        runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .error = Some(bounded_status_error(&format!("{error:#}")));
        tracing::warn!(error = %format_args!("{error:#}"), "WireGuard session stopped");
    }
}

pub(crate) struct WireGuardSession {
    config: Arc<WireGuardConfig>,
    command: Channel,
    driver_commands: mpsc::Sender<DriverCommand>,
    healthy: Arc<AtomicBool>,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
    next_port: AtomicU16,
    dns_cache: RwLock<HashMap<String, DnsCacheEntry>>,
    dns_flights: DnsFlights,
    stack_task: JoinHandle<()>,
    driver_task: JoinHandle<()>,
    peer_tasks: Vec<JoinHandle<()>>,
    inbound_tasks: Option<inbound::PeerInboundTasks>,
    /// Resolver for refreshing direct peer endpoints.
    endpoint_resolver: EndpointResolver,
    /// Peers carried by an underlying policy, with their task's queue.
    underlying_peers: Vec<(usize, mpsc::Sender<PeerOutgoing>)>,
}

type EndpointResolver = Arc<arc_swap::ArcSwapOption<DnsResolver>>;

impl fmt::Debug for WireGuardSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardSession")
            .field("config", &self.config)
            .field("healthy", &self.healthy.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Drop for WireGuardSession {
    fn drop(&mut self) {
        self.driver_task.abort();
        self.stack_task.abort();
        for task in &self.peer_tasks {
            task.abort();
        }
        if let Some(tasks) = &self.inbound_tasks {
            tasks.abort();
        }
    }
}

impl WireGuardSession {
    async fn start(
        config: Arc<WireGuardConfig>,
        transports: Vec<PeerTransport>,
        ecn: EcnMode,
        inbound_slot: Option<PeerInboundSlot>,
    ) -> Result<Arc<Self>> {
        if transports.len() != config.peers.len() {
            bail!(
                "WireGuard transport count {} does not match peer count {}",
                transports.len(),
                config.peers.len()
            );
        }

        let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: transports
                .iter()
                .map(|transport| match transport {
                    PeerTransport::Direct { socket, .. } => WireGuardPeerRuntime {
                        transport: "direct".into(),
                        transport_endpoint: socket
                            .peer_addr()
                            .ok()
                            .map(|endpoint| endpoint.to_string()),
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                    PeerTransport::Policy(_) => WireGuardPeerRuntime {
                        transport: "underlying_policy".into(),
                        transport_endpoint: None,
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                    PeerTransport::Listen { address, .. } => WireGuardPeerRuntime {
                        transport: "listen".into(),
                        transport_endpoint: address.map(|address| address.to_string()),
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                })
                .collect(),
            error: None,
        }));

        let mut netstack_config = ts_netstack_smoltcp::netcore::Config {
            mtu: NETSTACK_MTU,
            udp_buffer_size: 65_535,
            udp_message_count: 64,
            tcp_buffer_size: 64 * 1024,
            command_channel_capacity: Some(256),
            ..Default::default()
        };
        netstack_config.mtu = NETSTACK_MTU;
        let (stack_pipe, network_pipe) = WakingPipe::bounded(NETWORK_PACKET_QUEUE);
        let device = WakingPipeDev {
            pipe: stack_pipe,
            medium: Medium::Ip,
            mtu: NETSTACK_MTU,
        };
        let stack = Netstack::new(device, netstack_config);
        let command = stack.command_channel();
        let stack_task = stack.spawn_tokio();
        let addresses = config
            .self_ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(config.self_ipv6.map(IpAddr::V6));
        if let Err(error) = command.set_ips(addresses).await {
            stack_task.abort();
            return Err(anyhow::anyhow!(error)).context("configure WireGuard userspace netstack");
        }
        let (inbound, inbound_tasks) = match inbound_slot.filter(|_| config.peer_access()) {
            Some(slot) => match inbound::start(&config, slot).await {
                Ok((inbound, egress, tasks)) => (Some((inbound, egress)), Some(tasks)),
                Err(error) => {
                    stack_task.abort();
                    return Err(error);
                }
            },
            None => (None, None),
        };

        let (peer_event_tx, peer_events) = mpsc::channel(NETWORK_PACKET_QUEUE);
        let mut peer_senders = Vec::with_capacity(transports.len());
        let mut peer_tasks = Vec::with_capacity(transports.len() + 1);
        let mut listen_endpoint = None;
        let endpoint_resolver = EndpointResolver::default();
        let mut underlying_peers = Vec::new();
        for (index, transport) in transports.into_iter().enumerate() {
            let (sender, receiver) = mpsc::channel(NETWORK_PACKET_QUEUE);
            peer_senders.push(sender);
            let events = peer_event_tx.clone();
            let endpoint_host = config.peers[index].endpoint_host.clone();
            let endpoint_port = config.peers[index].endpoint_port;
            peer_tasks.push(match transport {
                PeerTransport::Direct {
                    socket,
                    resolver,
                    metrics,
                } => {
                    if resolver.is_some() {
                        endpoint_resolver.store(resolver);
                    }
                    crate::runtime::dns::spawn_connector_task(
                        crate::runtime::dns::inherit_connector_dns(run_direct_peer(
                            PeerWorker {
                                peer: index,
                                outgoing: receiver,
                                incoming: events,
                                runtime: Arc::clone(&runtime),
                            },
                            config.peers[index].clone(),
                            socket,
                            Arc::clone(&endpoint_resolver),
                            metrics,
                        )),
                    )
                }
                PeerTransport::Policy(datagram) => {
                    underlying_peers.push((index, peer_senders[index].clone()));
                    crate::runtime::dns::spawn_connector_task(
                        crate::runtime::dns::inherit_connector_dns(run_policy_peer(
                            PeerWorker {
                                peer: index,
                                outgoing: receiver,
                                incoming: events,
                                runtime: Arc::clone(&runtime),
                            },
                            endpoint_host,
                            endpoint_port,
                            datagram,
                        )),
                    )
                }
                PeerTransport::Listen {
                    endpoint,
                    address,
                    metrics,
                } => {
                    listen_endpoint.get_or_insert_with(|| Arc::clone(&endpoint));
                    tokio::spawn(listen::run_listen_peer(
                        index,
                        endpoint,
                        address,
                        receiver,
                        Arc::clone(&runtime),
                        metrics.udp_traffic_context(),
                    ))
                }
            });
        }
        if let Some(endpoint) = listen_endpoint {
            peer_tasks.push(tokio::spawn(listen::run_listen_demux(
                endpoint,
                config.private_key,
                config.peers.iter().map(|peer| peer.public_key).collect(),
                peer_event_tx.clone(),
            )));
        }
        drop(peer_event_tx);

        let private = x25519::StaticSecret::from(config.private_key);
        let peers = config
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| TunnelPeer {
                config: peer.clone(),
                tunnel: Tunn::new(
                    private.clone(),
                    x25519::PublicKey::from(peer.public_key),
                    peer.preshared_key,
                    peer.keepalive,
                    u32::try_from(index + 1).expect("bounded WireGuard peer count"),
                    None,
                ),
            })
            .collect();
        let healthy = Arc::new(AtomicBool::new(true));
        let (driver_commands, driver_command_rx) = mpsc::channel(DRIVER_COMMAND_QUEUE);
        let driver_task = crate::runtime::dns::spawn_connector_task(
            crate::runtime::dns::inherit_connector_dns(run_wireguard_driver(
                Arc::clone(&config),
                peers,
                DriverIo {
                    pipe: network_pipe,
                    peer_transports: peer_senders,
                    peer_events,
                    commands: driver_command_rx,
                    inbound,
                },
                Arc::clone(&healthy),
                Arc::clone(&runtime),
                ecn,
            )),
        );
        Ok(Arc::new(Self {
            config,
            command,
            driver_commands,
            healthy,
            runtime,
            active_tcp: Arc::new(AtomicUsize::new(0)),
            active_udp: Arc::new(AtomicUsize::new(0)),
            next_port: AtomicU16::new(rand::random()),
            dns_cache: RwLock::new(HashMap::new()),
            dns_flights: DnsFlights::default(),
            stack_task,
            driver_task,
            peer_tasks,
            inbound_tasks,
            endpoint_resolver,
            underlying_peers,
        }))
    }

    /// Resolve later endpoint refreshes with `resolver`.
    pub(crate) fn rebind_endpoint_resolver(&self, resolver: Option<Arc<DnsResolver>>) {
        if resolver.is_some() {
            self.endpoint_resolver.store(resolver);
        }
    }

    /// Indices of the peers carried by an underlying policy.
    pub(crate) fn underlying_peers(&self) -> impl Iterator<Item = usize> + '_ {
        self.underlying_peers.iter().map(|(peer, _)| *peer)
    }

    /// Carry `peer` over `datagram` from now on. The tunnel keeps its keys,
    /// so the peer sees only an endpoint change.
    pub(crate) async fn replace_underlying_transport(
        &self,
        peer: usize,
        datagram: PolicyDatagram,
    ) -> bool {
        let Some((_, sender)) = self
            .underlying_peers
            .iter()
            .find(|(candidate, _)| *candidate == peer)
        else {
            return false;
        };
        sender
            .send(PeerOutgoing::Transport(Box::new(datagram)))
            .await
            .is_ok()
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
            && !self.stack_task.is_finished()
            && !self.driver_task.is_finished()
            && self.peer_tasks.iter().all(|task| !task.is_finished())
            && self
                .inbound_tasks
                .as_ref()
                .is_none_or(|tasks| !tasks.is_finished())
    }

    fn allocate_port(&self) -> u16 {
        EPHEMERAL_PORT_START + self.next_port.fetch_add(1, Ordering::Relaxed) % EPHEMERAL_PORT_COUNT
    }

    fn route_for(&self, address: IpAddr) -> Result<()> {
        if self.config.local_ip_for(address).is_none() {
            bail!(
                "WireGuard has no local {} tunnel address",
                if address.is_ipv4() { "IPv4" } else { "IPv6" }
            );
        }
        if self.config.peer_for(address).is_none() {
            bail!("no WireGuard peer allowed-ips route for {address}");
        }
        Ok(())
    }

    async fn connect_ip(
        self: &Arc<Self>,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<OwnedWireGuardStream> {
        self.route_for(remote.ip())?;
        let local_ip = self
            .config
            .local_ip_for(remote.ip())
            .expect("route_for checked local family");
        let mut last_error = None;
        for _ in 0..MAX_SOCKET_BIND_ATTEMPTS {
            let local = SocketAddr::new(local_ip, self.allocate_port());
            match tokio::time::timeout(timeout, self.command.tcp_connect(local, remote)).await {
                Ok(Ok(stream)) => {
                    self.active_tcp.fetch_add(1, Ordering::AcqRel);
                    return Ok(OwnedWireGuardStream {
                        inner: stream,
                        session: Arc::clone(self),
                    });
                }
                // The netstack reports a SYN answered by a reset as a reset
                // connect, or as a missing socket once it has reaped it. The
                // port refused the connection; another local port won't help.
                Ok(Err(
                    error @ (ts_netstack_smoltcp::netcore::Error::ConnectionReset
                    | ts_netstack_smoltcp::netcore::Error::Internal(
                        ts_netstack_smoltcp::netcore::InternalErrorKind::BadSocketHandle,
                    )),
                )) => {
                    tracing::debug!(%remote, %error, "WireGuard TCP connect refused");
                    return Err(anyhow::Error::new(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "Connection refused",
                    )))
                    .with_context(|| format!("WireGuard TCP connect to {remote}"));
                }
                Ok(Err(error)) => last_error = Some(anyhow::anyhow!(error)),
                Err(_) => bail!("WireGuard TCP connect to {remote} timed out after {timeout:?}"),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no WireGuard local TCP port available")))
            .with_context(|| format!("WireGuard TCP connect to {remote}"))
    }

    pub(crate) async fn connect(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<AnyStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let operation = async {
            let addresses = self.resolve_target(host).await?;
            let mut last_error = None;
            let candidate_count = addresses.len();
            for (index, address) in addresses.into_iter().enumerate() {
                // Preserve resolver order while reserving time for the remaining
                // addresses. This budget also bounds all local bind retries.
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let candidates = u32::try_from(candidate_count - index).unwrap_or(u32::MAX);
                let budget = remaining / candidates;
                if budget.is_zero() {
                    bail!("WireGuard TCP address attempts exhausted the connect budget");
                }
                let remote = SocketAddr::new(address, port);
                match tokio::time::timeout(budget, self.connect_ip(remote, budget)).await {
                    Ok(Ok(stream)) => return Ok(AnyStream::new(stream)),
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {
                        last_error = Some(anyhow::anyhow!(
                            "WireGuard TCP connect to {remote} exhausted its address budget"
                        ));
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| {
                anyhow::anyhow!("WireGuard resolved `{host}` to no usable addresses")
            }))
        };
        tokio::time::timeout_at(deadline, operation)
            .await
            .with_context(|| {
                format!("WireGuard connect to {host}:{port} timed out after {timeout:?}")
            })?
    }

    async fn bind_udp(
        self: &Arc<Self>,
        local_ip: IpAddr,
    ) -> Result<Arc<ts_netstack_smoltcp::netsock::UdpSocket>> {
        let mut last_error = None;
        for _ in 0..MAX_SOCKET_BIND_ATTEMPTS {
            let endpoint = SocketAddr::new(local_ip, self.allocate_port());
            match self.command.udp_bind(endpoint).await {
                Ok(socket) => return Ok(Arc::new(socket)),
                Err(error) => last_error = Some(anyhow::anyhow!(error)),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no WireGuard local UDP port available")))
            .context("bind WireGuard UDP socket")
    }

    pub(crate) async fn open_udp(self: &Arc<Self>) -> Result<WireGuardUdp> {
        let udp = WireGuardUdp::new(Arc::clone(self)).await?;
        self.active_udp.fetch_add(1, Ordering::AcqRel);
        Ok(udp)
    }

    async fn native_probe(&self, timeout: Duration) -> Result<u64> {
        let (response, result) = oneshot::channel();
        self.driver_commands
            .send(DriverCommand::Probe {
                started: Instant::now(),
                response,
            })
            .await
            .context("WireGuard session driver stopped before native probe")?;
        tokio::time::timeout(timeout, result)
            .await
            .context("WireGuard native peer handshake timed out")?
            .context("WireGuard session driver stopped during native probe")?
            .map_err(anyhow::Error::msg)
    }
}

struct OwnedWireGuardStream {
    inner: ts_netstack_smoltcp::netsock::TcpStream,
    session: Arc<WireGuardSession>,
}

impl Drop for OwnedWireGuardStream {
    fn drop(&mut self) {
        self.session.active_tcp.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AsyncRead for OwnedWireGuardStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for OwnedWireGuardStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    scope: String,
    identity_digest: [u8; 32],
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
}

static SESSION_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<WireGuardSession>>>> = OnceLock::new();
static SESSION_LOCKS: OnceLock<Mutex<HashMap<PoolKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Arc<WireGuardSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn connect_lock(key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_session(key: &PoolKey) -> Option<Arc<WireGuardSession>> {
    let mut pool = session_pool().lock().unwrap();
    if pool.get(key).is_some_and(|session| !session.is_healthy()) {
        pool.remove(key);
        super::pool_metrics::telemetry("wireguard").record_rebuild();
    }
    let session = pool.get(key).cloned();
    sync_pool_metrics(&pool);
    if session.is_some() {
        super::pool_metrics::telemetry("wireguard").record_reuse();
    }
    session
}

fn sync_pool_metrics(pool: &HashMap<PoolKey, Arc<WireGuardSession>>) {
    super::pool_metrics::telemetry("wireguard").sync_from_pool_iter(
        pool.values().map(|_| 1),
        pool.values().map(|session| {
            usize::from(
                session.active_tcp.load(Ordering::Acquire) > 0
                    || session.active_udp.load(Ordering::Acquire) > 0,
            )
        }),
    );
}

fn configured_runtime_status(
    config: &WireGuardConfig,
    chained_transport: bool,
) -> WireGuardRuntimeStatus {
    let transport = if config.listen_port.is_some() {
        "listen"
    } else if chained_transport {
        "underlying_policy"
    } else {
        "direct"
    };
    WireGuardRuntimeStatus {
        state: "idle".into(),
        transport: transport.into(),
        local_addresses: config
            .self_ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(config.self_ipv6.map(IpAddr::V6))
            .map(|address| address.to_string())
            .collect(),
        dns_servers: config.dns_servers.iter().map(ToString::to_string).collect(),
        active_tcp: 0,
        active_udp: 0,
        peers: config
            .peers
            .iter()
            .map(|peer| WireGuardPeerStatus {
                endpoint: configured_peer_endpoint(peer),
                transport: transport.into(),
                transport_endpoint: None,
                allowed_ip_routes: peer.allowed_ips.len(),
                handshake_state: "idle".into(),
                last_handshake_age_ms: None,
                error: None,
            })
            .collect(),
        error: None,
    }
}

pub(crate) fn runtime_status(
    scope: &str,
    config: &WireGuardConfig,
    ecn: EcnMode,
    chained_transport: bool,
) -> WireGuardRuntimeStatus {
    let mut report = configured_runtime_status(config, chained_transport);
    let session = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(key, _)| {
            key.scope == scope && key.identity_digest == config.identity_digest && key.ecn == ecn
        })
        .map(|(_, session)| Arc::clone(session));
    let Some(session) = session else {
        return report;
    };
    session.populate_runtime_status(&mut report, config);
    report
}

impl WireGuardSession {
    fn populate_runtime_status(
        &self,
        report: &mut WireGuardRuntimeStatus,
        config: &WireGuardConfig,
    ) {
        report.active_tcp = self.active_tcp.load(Ordering::Acquire);
        report.active_udp = self.active_udp.load(Ordering::Acquire);
        let healthy = self.is_healthy();
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        report.error = runtime.error.clone();
        report.peers = config
            .peers
            .iter()
            .zip(&runtime.peers)
            .map(|(peer, status)| {
                let last_handshake_age_ms = status.last_handshake.map(|handshake| {
                    handshake.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
                });
                let handshake_state = if status.last_handshake.is_some() {
                    "ready"
                } else if status.handshake_started.is_some() {
                    "initiating"
                } else if healthy {
                    "waiting"
                } else {
                    "failed"
                };
                WireGuardPeerStatus {
                    endpoint: configured_peer_endpoint(peer),
                    transport: status.transport.clone(),
                    transport_endpoint: status.transport_endpoint.clone(),
                    allowed_ip_routes: peer.allowed_ips.len(),
                    handshake_state: handshake_state.into(),
                    last_handshake_age_ms,
                    error: status.error.clone(),
                }
            })
            .collect();
        let ready = runtime
            .peers
            .iter()
            .any(|peer| peer.last_handshake.is_some());
        drop(runtime);
        report.state = if healthy {
            if ready { "ready" } else { "starting" }
        } else {
            if report.error.is_none() {
                report.error = Some("WireGuard session tasks stopped".into());
            }
            "failed"
        }
        .into();
    }
}

fn store_session(key: PoolKey, session: Arc<WireGuardSession>) {
    let telemetry = super::pool_metrics::telemetry("wireguard");
    let mut pool = session_pool().lock().unwrap();
    pool.retain(|_, session| session.is_healthy());
    let evicts = !pool.contains_key(&key) && pool.len() >= MAX_POOLED_SESSIONS;
    insert_bounded_session(&mut pool, key, session, MAX_POOLED_SESSIONS);
    if evicts {
        telemetry.record_eviction();
    }
    sync_pool_metrics(&pool);
}

fn insert_bounded_session<K, V>(
    pool: &mut HashMap<K, Arc<V>>,
    key: K,
    session: Arc<V>,
    capacity: usize,
) where
    K: Clone + Eq + Hash,
{
    assert!(capacity > 0, "session pool capacity must be non-zero");
    while !pool.contains_key(&key) && pool.len() >= capacity {
        let evicted = pool
            .iter()
            .find(|(_, session)| Arc::strong_count(session) == 1)
            .map(|(key, _)| key.clone())
            .or_else(|| pool.keys().next().cloned());
        let evicted = evicted.expect("a full session pool must contain an entry");
        pool.remove(&evicted);
    }
    pool.insert(key, session);
}

pub(crate) async fn session_reused<F, Fut>(
    scope: String,
    config: Arc<WireGuardConfig>,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
    inbound: Option<PeerInboundSlot>,
    make_transports: F,
) -> Result<Arc<WireGuardSession>>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<Vec<PeerTransport>>> + Send,
{
    let key = PoolKey {
        scope,
        identity_digest: config.identity_digest,
        physical_dial,
        ecn,
    };
    if let Some(session) = cached_session(&key) {
        return Ok(session);
    }
    let lock = connect_lock(&key);
    let _guard = lock.lock().await;
    if let Some(session) = cached_session(&key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("wireguard");
    telemetry.record_miss();
    let transports = make_transports().await?;
    let session = WireGuardSession::start(config, transports, ecn, inbound)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    tracing::debug!(scope = %key.scope, "created WireGuard session");
    store_session(key, Arc::clone(&session));
    telemetry.record_created();
    Ok(session)
}

pub(crate) async fn native_probe_reused<F, Fut>(
    scope: String,
    config: Arc<WireGuardConfig>,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
    inbound: Option<PeerInboundSlot>,
    make_transports: F,
    probe_timeout: Duration,
) -> Result<u64>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<Vec<PeerTransport>>> + Send,
{
    let budget = probe_timeout.saturating_add(INITIALIZATION_ALLOWANCE);
    tokio::time::timeout(budget, async {
        let session =
            session_reused(scope, config, physical_dial, ecn, inbound, make_transports).await?;
        session.native_probe(probe_timeout).await
    })
    .await
    .context("WireGuard native probe exceeded initialization and probe budget")?
}

/// A session shared with a replacement engine.
pub(crate) struct SessionAdoption {
    session: Arc<WireGuardSession>,
    key: PoolKey,
}

impl SessionAdoption {
    pub(crate) fn session(&self) -> &Arc<WireGuardSession> {
        &self.session
    }

    /// Pool the session under `scope` too, unless a healthy session holds it.
    pub(crate) fn alias(&self, scope: String) {
        let key = PoolKey {
            scope,
            ..self.key.clone()
        };
        let mut pool = session_pool().lock().unwrap();
        if pool.get(&key).is_some_and(|current| current.is_healthy()) {
            return;
        }
        pool.insert(key, Arc::clone(&self.session));
        sync_pool_metrics(&pool);
    }
}

/// Share the healthy session pooled under `previous_scope` under `scope`
/// as well, when its section, physical dial and ECN mode are unchanged.
pub(crate) fn adopt_session(
    previous_scope: String,
    scope: String,
    config: &WireGuardConfig,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
) -> Option<SessionAdoption> {
    let key = |scope| PoolKey {
        scope,
        identity_digest: config.identity_digest,
        physical_dial,
        ecn,
    };
    let mut pool = session_pool().lock().unwrap();
    let session = pool
        .get(&key(previous_scope))
        .filter(|session| session.is_healthy())
        .cloned()?;
    let scope = key(scope);
    if pool.get(&scope).is_some_and(|current| current.is_healthy()) {
        return None;
    }
    pool.insert(scope.clone(), Arc::clone(&session));
    sync_pool_metrics(&pool);
    Some(SessionAdoption {
        session,
        key: scope,
    })
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut pool = session_pool().lock().unwrap();
    pool.retain(|key, _| !key.scope.starts_with(prefix));
    sync_pool_metrics(&pool);
    drop(pool);
    if let Some(locks) = SESSION_LOCKS.get() {
        locks
            .lock()
            .unwrap()
            .retain(|key, _| !key.scope.starts_with(prefix));
    }
}

enum UdpReceive {
    Packet(SocketAddr, Bytes),
    Error(String),
}

#[derive(Default)]
struct UdpNameCache {
    entries: HashMap<SocketAddr, (String, Instant)>,
}

impl UdpNameCache {
    fn record(&mut self, remote: SocketAddr, host: &str, now: Instant) {
        // Numeric destinations already round-trip through the IP fallback.
        // Remove any old domain mapping when the caller switches to an IP.
        if host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
        {
            self.entries.remove(&remote);
            return;
        }
        if let Some((name, touched)) = self.entries.get_mut(&remote) {
            host.clone_into(name);
            *touched = now;
            return;
        }
        // Hits do not scan the table. Expired entries are necessarily older
        // than live entries, so capacity eviction reclaims them first.
        if self.entries.len() >= MAX_UDP_NAME_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .map(|(remote, (_, touched))| (*touched, *remote))
                .min()
                .map(|(_, remote)| remote);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(remote, (host.to_string(), now));
    }

    fn lookup(&mut self, remote: SocketAddr, now: Instant) -> Option<String> {
        if self.entries.get(&remote).is_some_and(|(_, touched)| {
            now.saturating_duration_since(*touched) >= UDP_NAME_IDLE_TTL
        }) {
            self.entries.remove(&remote);
            return None;
        }
        self.entries.get_mut(&remote).map(|(name, touched)| {
            *touched = now;
            name.clone()
        })
    }
}

pub(crate) struct WireGuardUdp {
    session: Arc<WireGuardSession>,
    ipv4: Option<Arc<ts_netstack_smoltcp::netsock::UdpSocket>>,
    ipv6: Option<Arc<ts_netstack_smoltcp::netsock::UdpSocket>>,
    incoming: mpsc::Receiver<UdpReceive>,
    tasks: Vec<JoinHandle<()>>,
    names: UdpNameCache,
}

impl WireGuardUdp {
    async fn new(session: Arc<WireGuardSession>) -> Result<Self> {
        let ipv4 = match session.config.self_ipv4 {
            Some(address) => Some(session.bind_udp(IpAddr::V4(address)).await?),
            None => None,
        };
        let ipv6 = match session.config.self_ipv6 {
            Some(address) => Some(session.bind_udp(IpAddr::V6(address)).await?),
            None => None,
        };
        let (sender, incoming) = mpsc::channel(NETWORK_PACKET_QUEUE);
        let mut tasks = Vec::new();
        for socket in ipv4.iter().chain(ipv6.iter()) {
            let socket = Arc::clone(socket);
            let sender = sender.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    match socket.recv_from_bytes().await {
                        Ok((remote, packet)) => {
                            if sender
                                .send(UdpReceive::Packet(remote, packet))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = sender
                                .send(UdpReceive::Error(format!(
                                    "WireGuard UDP receive failed: {error}"
                                )))
                                .await;
                            return;
                        }
                    }
                }
            }));
        }
        drop(sender);
        Ok(Self {
            session,
            ipv4,
            ipv6,
            incoming,
            tasks,
            names: UdpNameCache::default(),
        })
    }

    pub(crate) async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let addresses = self.session.resolve_target(host).await?;
        let mut last_error = None;
        for address in addresses {
            if let Err(error) = self.session.route_for(address) {
                last_error = Some(error);
                continue;
            }
            let socket = match address {
                IpAddr::V4(_) => self.ipv4.as_ref(),
                IpAddr::V6(_) => self.ipv6.as_ref(),
            };
            let Some(socket) = socket else {
                continue;
            };
            let remote = SocketAddr::new(address, port);
            match socket.send_to(remote, payload).await {
                Ok(()) => {
                    self.names.record(remote, host, Instant::now());
                    return Ok(());
                }
                Err(error) => last_error = Some(anyhow::anyhow!(error)),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("WireGuard resolved `{host}` to no usable UDP destination")
        }))
    }

    pub(crate) async fn recv(&mut self) -> Result<UdpSessionPacket> {
        match self.incoming.recv().await {
            Some(UdpReceive::Packet(remote, packet)) => Ok((
                self.names
                    .lookup(remote, Instant::now())
                    .unwrap_or_else(|| remote.ip().to_string()),
                remote.port(),
                packet.to_vec(),
            )),
            Some(UdpReceive::Error(error)) => bail!(error),
            None => bail!("WireGuard UDP receive tasks stopped"),
        }
    }
}

impl Drop for WireGuardUdp {
    fn drop(&mut self) {
        self.session.active_udp.fetch_sub(1, Ordering::AcqRel);
        for task in &self.tasks {
            task.abort();
        }
    }
}

// One deadline includes bind/send/UDP receive and every TCP fallback read.
// UDP callers cannot rely on the outer TCP connect deadline for protection.
async fn complete_dns_exchange<T>(exchange: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(DNS_QUERY_TIMEOUT, exchange)
        .await
        .context("tunneled DNS exchange timed out")?
}

#[cfg(test)]
mod udp_name_cache_tests {
    use super::*;

    fn endpoint(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 1], port))
    }

    #[test]
    fn name_cache_is_bounded_and_keeps_recently_used_destinations() {
        let mut cache = UdpNameCache::default();
        let now = Instant::now();
        for port in 0..MAX_UDP_NAME_ENTRIES as u16 {
            cache.record(endpoint(port), "probe.example.test", now);
        }
        let later = now + Duration::from_secs(1);
        assert!(cache.lookup(endpoint(0), later).is_some());
        cache.record(
            endpoint(MAX_UDP_NAME_ENTRIES as u16),
            "next.example.test",
            later,
        );
        assert_eq!(cache.entries.len(), MAX_UDP_NAME_ENTRIES);
        assert!(cache.lookup(endpoint(0), later).is_some());
        assert!(cache.lookup(endpoint(1), later).is_none());
        for port in 0..(MAX_UDP_NAME_ENTRIES as u16 + 64) {
            cache.record(endpoint(port), "churn.example.test", later);
            assert!(cache.entries.len() <= MAX_UDP_NAME_ENTRIES);
        }
    }

    #[test]
    fn idle_entries_expire_and_numeric_destinations_clear_old_names() {
        let mut cache = UdpNameCache::default();
        let now = Instant::now();
        cache.record(endpoint(1), "probe.example.test", now);
        assert!(cache.lookup(endpoint(1), now + UDP_NAME_IDLE_TTL).is_none());
        assert!(cache.entries.is_empty());
        cache.record(endpoint(1), "probe.example.test", now);
        cache.record(endpoint(1), "203.0.113.1", now);
        assert!(cache.lookup(endpoint(1), now).is_none());
    }
}

#[cfg(test)]
mod dns_deadline_tests {
    use super::*;

    #[tokio::test]
    async fn dns_exchange_preserves_success_and_errors() {
        assert_eq!(complete_dns_exchange(async { Ok(42) }).await.unwrap(), 42);
        let error: Result<()> = complete_dns_exchange(async { bail!("mock DNS error") }).await;
        assert!(error.unwrap_err().to_string().contains("mock DNS error"));
    }

    #[tokio::test]
    async fn dns_exchange_bounds_stalled_tcp_response_body() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(&32u16.to_be_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = complete_dns_exchange(async {
            let len = client.read_u16().await?;
            let mut body = vec![0; usize::from(len)];
            client.read_exact(&mut body).await?;
            Ok(())
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
        writer.abort();
        let _ = writer.await;
    }
}

#[derive(Clone)]
struct DnsCacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

impl WireGuardSession {
    async fn resolve_target(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>> {
        let host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![address]);
        }
        if host.is_empty() {
            bail!("WireGuard destination host is empty");
        }
        let mut cache_key = host.to_ascii_lowercase();
        // `[Host]` comes before the session's own DNS. An alias is one hop:
        // the target is resolved by the session without another match.
        let resolver = self.endpoint_resolver.load_full();
        if let Some(resolver) = resolver {
            match resolver.resolve_host_item(&cache_key).await {
                SessionHostItem::Unmapped => {}
                SessionHostItem::Invalid => {
                    bail!("[Host] item for `{host}` is invalid");
                }
                SessionHostItem::Addresses(addresses) => {
                    let addresses = self.order_routable(addresses);
                    if addresses.is_empty() {
                        bail!("[Host] addresses for `{host}` are not routable through WireGuard");
                    }
                    return Ok(addresses);
                }
                SessionHostItem::Alias(target) => {
                    let target = target.trim_end_matches('.').to_ascii_lowercase();
                    if let Ok(address) = target.parse::<IpAddr>() {
                        return Ok(vec![address]);
                    }
                    cache_key = target;
                }
            }
        }
        if let Some(entry) = self.dns_cache.read().await.get(&cache_key)
            && entry.expires > Instant::now()
        {
            return Ok(entry.addresses.clone());
        }

        let flight = self.dns_flights.join(&cache_key)?;
        flight
            .run(|| self.resolve_target_uncached(&cache_key))
            .await
    }

    /// Keeps addresses this session can route, preferred family first.
    fn order_routable(&self, mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        addresses.retain(|address| {
            self.config.local_ip_for(*address).is_some() && self.config.peer_for(*address).is_some()
        });
        addresses.sort_by_key(|address| {
            if address.is_ipv6() == self.config.prefer_ipv6 {
                0
            } else {
                1
            }
        });
        addresses.dedup();
        addresses
    }

    async fn resolve_target_uncached(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>> {
        // Close the race between the initial cache check and joining a flight.
        if let Some(entry) = self.dns_cache.read().await.get(host)
            && entry.expires > Instant::now()
        {
            return Ok(entry.addresses.clone());
        }
        let servers = self.effective_dns_servers()?;
        if servers.is_empty() {
            bail!(
                "WireGuard policy has no dns-server; hostname destination `{host}` is unavailable"
            );
        }
        let started = Instant::now();
        let answer = query_address_families(
            async {
                let answer = if self.config.self_ipv4.is_some() {
                    self.query_dns_family(host, 1, &servers).await
                } else {
                    Ok(AddressAnswer::default())
                }?;
                Ok(retain_routable_addresses(&self.config, answer))
            },
            async {
                let answer = if self.config.self_ipv6.is_some() {
                    self.query_dns_family(host, 28, &servers).await
                } else {
                    Ok(AddressAnswer::default())
                }?;
                Ok(retain_routable_addresses(&self.config, answer))
            },
        )
        .await
        .with_context(|| format!("WireGuard DNS resolution of `{host}`"))?;
        // Age conservatively from before the queries, so waiting for the other
        // address family never extends a short TTL. TTL zero is never cached.
        let expires = answer.ttl.and_then(|ttl| started.checked_add(ttl));
        let addresses = self.order_routable(answer.ips);
        if addresses.is_empty() {
            bail!("WireGuard DNS resolution of `{host}` returned no routable A/AAAA answers");
        }

        let Some(expires) = expires.filter(|expires| *expires > Instant::now()) else {
            return Ok(addresses);
        };
        let mut cache = self.dns_cache.write().await;
        cache.retain(|_, entry| entry.expires > Instant::now());
        if cache.len() >= MAX_DNS_CACHE_ENTRIES
            && let Some(evicted) = cache.keys().next().cloned()
        {
            cache.remove(&evicted);
        }
        cache.insert(
            host.to_string(),
            DnsCacheEntry {
                addresses: addresses.clone(),
                expires,
            },
        );
        Ok(addresses)
    }

    async fn query_dns_family(
        self: &Arc<Self>,
        host: &str,
        query_type: u16,
        servers: &[SocketAddr],
    ) -> Result<AddressAnswer> {
        let mut last_error = None;
        for server in servers {
            match self.query_dns(*server, host, query_type).await {
                Ok(answer) => return Ok(answer),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no tunneled DNS servers available")))
    }

    fn effective_dns_servers(&self) -> Result<Vec<SocketAddr>> {
        let mut servers = Vec::new();
        let include_system = self.config.dns_servers.contains(&DnsServer::System);
        servers.extend(
            self.config
                .dns_servers
                .iter()
                .filter_map(|server| match server {
                    DnsServer::Address(address) => Some(*address),
                    DnsServer::System => None,
                }),
        );
        if include_system {
            servers.extend(system_dns_servers()?);
        }
        servers.retain(|server| {
            self.config.local_ip_for(server.ip()).is_some()
                && self.config.peer_for(server.ip()).is_some()
        });
        let mut seen = std::collections::HashSet::new();
        servers.retain(|server| seen.insert(*server));
        Ok(servers)
    }

    async fn query_dns(
        self: &Arc<Self>,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<AddressAnswer> {
        complete_dns_exchange(self.query_dns_inner(server, host, query_type))
            .await
            .with_context(|| format!("tunneled DNS exchange with {server}"))
    }

    async fn query_dns_inner(
        self: &Arc<Self>,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<AddressAnswer> {
        self.route_for(server.ip())?;
        let id = rand::random::<u16>();
        let query = build_dns_query(id, host, query_type)?;
        let local_ip = self
            .config
            .local_ip_for(server.ip())
            .expect("route_for checked DNS family");
        let socket = self.bind_udp(local_ip).await?;
        socket
            .send_to(server, &query)
            .await
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("send tunneled DNS query to {server}"))?;
        let received = tokio::time::timeout(DNS_QUERY_TIMEOUT, socket.recv_from_bytes())
            .await
            .with_context(|| format!("tunneled DNS query to {server} timed out"))?
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("receive tunneled DNS response from {server}"))?;
        if received.0 != server {
            bail!(
                "tunneled DNS response came from {}, expected {server}",
                received.0
            );
        }
        if let Some(answer) = parse_address_response(&query, &received.1, true)? {
            return Ok(answer);
        }

        let mut stream = self.connect_ip(server, DNS_QUERY_TIMEOUT).await?;
        let length = u16::try_from(query.len()).context("WireGuard DNS query is too large")?;
        stream.inner.write_all(&length.to_be_bytes()).await?;
        stream.inner.write_all(&query).await?;
        let response_length = stream.inner.read_u16().await?;
        let mut response = vec![0; usize::from(response_length)];
        stream.inner.read_exact(&mut response).await?;
        parse_address_response(&query, &response, false)?
            .context("truncated DNS response after TCP fallback")
    }
}

fn retain_routable_addresses(config: &WireGuardConfig, mut answer: AddressAnswer) -> AddressAnswer {
    answer.ips.retain(|address| {
        config.local_ip_for(*address).is_some() && config.peer_for(*address).is_some()
    });
    answer
}

fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for WireGuard dns-server=system")?;
    let servers = contents
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            let address = line.strip_prefix("nameserver")?.trim();
            address
                .split_whitespace()
                .next()?
                .parse::<IpAddr>()
                .ok()
                .map(|address| SocketAddr::new(address, 53))
        })
        .collect::<Vec<_>>();
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver for WireGuard");
    }
    Ok(servers)
}

fn build_dns_query(id: u16, host: &str, query_type: u16) -> Result<Vec<u8>> {
    let mut query = Vec::with_capacity(host.len() + 32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0; 6]);
    let mut encoded_name_length = 1usize;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in WireGuard destination `{host}`");
        }
        encoded_name_length += label.len() + 1;
        if encoded_name_length > 255 {
            bail!("WireGuard destination name `{host}` is longer than 255 DNS octets");
        }
        query.push(u8::try_from(label.len()).expect("DNS label checked at 63 bytes"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn key(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    fn profile(section: &str) -> Profile {
        parse_str(
            &format!(
                "[Proxy]\nTunnel = wireguard, section-name=test\n[WireGuard test]\n{section}\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn compiles_multi_peer_routes_keys_dns_and_client_id() {
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 10.0.0.2\n\
             self-ip-v6 = fd00::2\n\
             dns-server = 10.0.0.1, [fd00::1]:5353\n\
             prefer-ipv6 = true\n\
             mtu = 1400\n\
             peer = (public-key = {}, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = gateway.example.test:51820, keepalive = 25, client-id = 83/12/235), (public-key = {}, preshared-key = {}, allowed-ips = 10.0.0.0/8, endpoint = 203.0.113.2:51821, client-id = 0xaabbcc)",
            key(1),
            key(2),
            key(3),
            key(4),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        assert_eq!(config.self_ipv4, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(config.self_ipv6, Some("fd00::2".parse().unwrap()));
        assert_eq!(config.mtu, 1400);
        assert!(config.prefer_ipv6);
        assert_eq!(config.peers.len(), 2);
        assert_eq!(config.peer_for("8.8.8.8".parse().unwrap()), Some(0));
        assert_eq!(config.peer_for("10.1.2.3".parse().unwrap()), Some(1));
        assert_eq!(config.peers[0].client_id, Some([83, 12, 235]));
        assert_eq!(config.peers[1].client_id, Some([0xaa, 0xbb, 0xcc]));
        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&key(1)));
        assert!(!debug.contains(&key(2)));
        assert!(!debug.contains(&key(4)));
        assert!(!config.uses_native_probe());
    }

    #[tokio::test]
    async fn unroutable_family_does_not_consume_the_response_grace() {
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             self-ip-v6 = 2001:db8::2\n\
             peer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.2:51820)",
            key(1),
            key(2),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        let answer = tokio::time::timeout(
            Duration::from_secs(2),
            query_address_families(
                async {
                    tokio::time::sleep(Duration::from_millis(550)).await;
                    Ok(retain_routable_addresses(
                        &config,
                        AddressAnswer {
                            ips: vec![IpAddr::from([203, 0, 113, 7])],
                            ttl: Some(Duration::from_secs(60)),
                            server: None,
                        },
                    ))
                },
                async {
                    Ok(retain_routable_addresses(
                        &config,
                        AddressAnswer {
                            ips: vec!["2001:db8::7".parse().unwrap()],
                            ttl: Some(Duration::from_secs(60)),
                            server: None,
                        },
                    ))
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 7])]);
    }

    #[tokio::test]
    #[cfg(target_os = "macos")]
    async fn direct_peer_endpoint_refresh_rebinds_its_metered_socket_across_families() {
        let old_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let old_endpoint = old_server.local_addr().unwrap();
        let new_server = UdpSocket::bind((Ipv6Addr::LOCALHOST, old_endpoint.port()))
            .await
            .unwrap();
        let new_endpoint = new_server.local_addr().unwrap();
        let config = parse_peer(&format!(
            "public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = peer.example.test:{}",
            key(2),
            old_endpoint.port(),
        ))
        .unwrap();
        let socket = connect_direct_endpoint(&config, &[old_endpoint])
            .await
            .unwrap();
        let responder = DnsResolver::new(crate::runtime::dns::DnsConfig {
            static_hosts: HashMap::from([(
                "peer.example.test".into(),
                vec![Ipv6Addr::LOCALHOST.into()],
            )]),
            ipv6: true,
            read_etc_hosts: false,
            encrypted_configured: true,
            ..Default::default()
        });
        let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_endpoint = dns.local_addr().unwrap();
        let dns_worker = tokio::spawn(async move {
            let mut request = [0; 2048];
            loop {
                let (length, source) = dns.recv_from(&mut request).await.unwrap();
                let response = crate::runtime::dns::answer_query(&responder, &request[..length])
                    .await
                    .unwrap()
                    .unwrap();
                dns.send_to(&response, source).await.unwrap();
            }
        });
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            servers: vec![dns_endpoint],
            ipv6: true,
            read_etc_hosts: false,
            ..Default::default()
        });
        let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: vec![WireGuardPeerRuntime {
                transport: "direct".into(),
                transport_endpoint: Some(old_endpoint.to_string()),
                handshake_started: None,
                last_handshake: None,
                error: None,
            }],
            error: None,
        }));
        let metrics = RuntimeMetrics::new();
        let (send, outgoing) = mpsc::channel(4);
        let (incoming, mut received) = mpsc::channel(4);
        let worker = tokio::spawn(run_direct_peer(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            config,
            socket,
            Arc::new(arc_swap::ArcSwapOption::from(Some(resolver))),
            Arc::clone(&metrics),
        ));
        let first = b"\x04first";
        send.send(PeerOutgoing::Packet(first.to_vec()))
            .await
            .unwrap();
        let mut buffer = [0; 32];
        let (bytes, peer) = old_server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..bytes], first);
        old_server.send_to(b"one", peer).await.unwrap();
        let Some(PeerEvent::Packet {
            peer: 0, packet, ..
        }) = received.recv().await
        else {
            panic!("missing first peer packet");
        };
        assert_eq!(packet, b"one");
        tokio::time::pause();
        tokio::time::advance(endpoint_refresh_interval()).await;
        tokio::time::resume();
        let expected_endpoint = new_endpoint.to_string();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if runtime.lock().unwrap().peers[0]
                    .transport_endpoint
                    .as_deref()
                    == Some(expected_endpoint.as_str())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let second = b"\x04second";
        send.send(PeerOutgoing::Packet(second.to_vec()))
            .await
            .unwrap();
        let (bytes, peer) =
            tokio::time::timeout(Duration::from_secs(1), new_server.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..bytes], second);
        new_server.send_to(b"two", peer).await.unwrap();
        let Some(PeerEvent::Packet {
            peer: 0, packet, ..
        }) = received.recv().await
        else {
            panic!("missing refreshed peer packet");
        };
        assert_eq!(packet, b"two");
        drop(send);
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap();
        dns_worker.abort();
        assert!(dns_worker.await.unwrap_err().is_cancelled());
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: (first.len() + second.len()) as u64,
                    received_bytes: 6
                },
            )]
        );
        assert_eq!(observed.udp_unattributed, Default::default());
    }

    async fn host_session() -> (Arc<WireGuardSession>, UdpSocket) {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {})",
            key(1),
            key(2),
            peer.local_addr().unwrap(),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        let transports = prepare_direct_transports(&config, None, RuntimeMetrics::new())
            .await
            .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
            .await
            .unwrap();
        (session, peer)
    }

    fn host_resolver(host_section: &str) -> Arc<DnsResolver> {
        let profile = parse_str(
            &format!("[Host]\n{host_section}\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = crate::runtime::dns::DnsConfig::from_profile(&profile, false, false, None);
        config.use_system_resolvers = false;
        DnsResolver::new(config)
    }

    #[tokio::test]
    async fn session_dns_applies_host_addresses_before_its_own_dns() {
        let (session, _peer) = host_session().await;
        // The session has no dns-server, so only [Host] can answer.
        assert!(session.resolve_target("pinned.example.test").await.is_err());
        session.rebind_endpoint_resolver(Some(host_resolver(
            "pinned.example.test = 192.0.2.77, 203.0.113.9\n\
             offnet.example.test = 203.0.113.9",
        )));
        assert_eq!(
            session
                .resolve_target("Pinned.Example.Test.")
                .await
                .unwrap(),
            vec![IpAddr::from([192, 0, 2, 77])],
            "addresses the tunnel cannot route are dropped"
        );
        let error = session
            .resolve_target("offnet.example.test")
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("not routable"), "{error:#}");
        // Names without an item still reach the session DNS.
        let error = session
            .resolve_target("plain.example.test")
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("no dns-server"), "{error:#}");
    }

    #[tokio::test]
    async fn session_dns_alias_is_one_hop_and_can_use_item_servers() {
        let (session, _peer) = host_session().await;
        let responder = DnsResolver::new(crate::runtime::dns::DnsConfig {
            static_hosts: HashMap::from([(
                "target.example.test".into(),
                vec![[192, 0, 2, 88].into()],
            )]),
            read_etc_hosts: false,
            encrypted_configured: true,
            ..Default::default()
        });
        let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_endpoint = dns.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut request = [0; 2048];
            loop {
                let (length, source) = dns.recv_from(&mut request).await.unwrap();
                let response = crate::runtime::dns::answer_query(&responder, &request[..length])
                    .await
                    .unwrap()
                    .unwrap();
                dns.send_to(&response, source).await.unwrap();
            }
        });
        session.rebind_endpoint_resolver(Some(host_resolver(&format!(
            "via.example.test = target.example.test, server:{dns_endpoint}\n\
             plain.example.test = target.example.test\n\
             target.example.test = 192.0.2.99\n\
             broken.example.test = bad alias"
        ))));
        assert_eq!(
            session.resolve_target("via.example.test").await.unwrap(),
            vec![IpAddr::from([192, 0, 2, 88])],
            "the item's server answers for the target"
        );
        // Without `server:` the session's own DNS resolves the target, and the
        // target's own [Host] item (192.0.2.99) is not consulted.
        let error = session
            .resolve_target("plain.example.test")
            .await
            .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains("no dns-server") && error.contains("`target.example.test`"),
            "{error}"
        );
        let error = session
            .resolve_target("broken.example.test")
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("invalid"), "{error:#}");
        worker.abort();
    }

    #[tokio::test]
    async fn native_probe_completes_on_first_valid_peer_handshake() {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([1_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([2_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        assert!(config.uses_native_probe());

        let scope = "wireguard-native-probe-status";
        let idle = runtime_status(scope, &config, EcnMode::Off, false);
        assert_eq!(idle.state, "idle");
        assert_eq!(idle.peers[0].handshake_state, "idle");
        let idle_debug = format!("{idle:?}");
        assert!(!idle_debug.contains(
            &base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes())
        ));
        assert!(
            !idle_debug.contains(
                &base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes())
            )
        );

        let server = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 77, None);
            let mut received = vec![0_u8; 2048];
            let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
            assert_eq!(received[0], 1, "expected a handshake initiation");
            let mut output = vec![0_u8; 2048];
            let response = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
            let TunnResult::WriteToNetwork(response) = response else {
                panic!("expected a handshake response");
            };
            let response_length = response.len();
            server_socket.send_to(response, client).await.unwrap();
            let (keepalive_length, source) = tokio::time::timeout(
                Duration::from_secs(2),
                server_socket.recv_from(&mut received),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(source, client);
            assert_eq!(&received[..4], &[4, 0, 0, 0]);
            assert_eq!(keepalive_length, 32);
            (length + keepalive_length, response_length)
        });

        let metrics = RuntimeMetrics::new();
        let transports = prepare_direct_transports(&config, None, Arc::clone(&metrics))
            .await
            .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
            .await
            .unwrap();
        store_session(
            PoolKey {
                scope: scope.into(),
                identity_digest: session.config.identity_digest,
                physical_dial: crate::runtime::outbound::DialOptions::default().physical_identity(),
                ecn: EcnMode::Off,
            },
            Arc::clone(&session),
        );
        let latency = session.native_probe(Duration::from_secs(2)).await.unwrap();
        assert!(latency >= 1);
        let ready = runtime_status(scope, &session.config, EcnMode::Off, false);
        assert_eq!(ready.state, "ready");
        assert_eq!(ready.transport, "direct");
        assert_eq!(ready.peers[0].handshake_state, "ready");
        assert!(ready.peers[0].last_handshake_age_ms.is_some());
        assert_eq!(
            ready.peers[0].transport_endpoint,
            Some(endpoint.to_string())
        );
        clear_session_scopes(scope);
        let (sent, received) = server.await.unwrap();
        #[cfg(target_os = "macos")]
        {
            let observed = metrics.interface_traffic_snapshot();
            assert_eq!(
                observed.interfaces,
                vec![(
                    "lo0".into(),
                    spike_transport::PhysicalTrafficSnapshot {
                        sent_bytes: sent as u64,
                        received_bytes: received as u64,
                    },
                )]
            );
            assert_eq!(observed.udp_unattributed, Default::default());
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (sent, received);
    }

    /// The peer at 192.0.2.1 sends 40000 -> 198.51.100.1:5353 through this
    /// node and expects the reply to come back encrypted.
    fn peer_udp_request() -> Vec<u8> {
        let mut request = vec![0_u8; 28 + 4];
        request[0] = 0x45;
        request[2..4].copy_from_slice(&32_u16.to_be_bytes());
        request[8] = 64;
        request[9] = 17;
        request[12..16].copy_from_slice(&[192, 0, 2, 1]);
        request[16..20].copy_from_slice(&[198, 51, 100, 1]);
        let checksum = ipv4_checksum(&request);
        request[10..12].copy_from_slice(&checksum.to_be_bytes());
        request[20..22].copy_from_slice(&40000_u16.to_be_bytes());
        request[22..24].copy_from_slice(&5353_u16.to_be_bytes());
        request[24..26].copy_from_slice(&12_u16.to_be_bytes());
        request[28..].copy_from_slice(b"ping");
        request
    }

    struct CaptureInbound(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<PeerInboundIo>>>);

    impl PeerInboundHandler for CaptureInbound {
        fn attach(&self, io: PeerInboundIo) {
            if let Some(sender) = self.0.lock().unwrap().take() {
                let _ = sender.send(io);
            }
        }
    }

    #[tokio::test]
    async fn listen_port_accepts_a_peer_and_replies_to_its_address() {
        let client_private = x25519::StaticSecret::from([3_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([4_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        // The connecting peer is listed second so routing by key and index
        // is exercised; the first peer never connects.
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             listen-port = 0\n\
             peer = (public-key = {}, allowed-ips = 203.0.113.0/24)\n\
             peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 198.51.100.0/24\")",
            base64::engine::general_purpose::STANDARD.encode(server_private.to_bytes()),
            key(9),
            base64::engine::general_purpose::STANDARD.encode(client_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        assert!(config.peer_access());

        let (attached, inbound_io) = tokio::sync::oneshot::channel();
        let handler: Arc<dyn PeerInboundHandler> =
            Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
        let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
        let transports = prepare_direct_transports(&config, None, RuntimeMetrics::new())
            .await
            .unwrap();
        let PeerTransport::Listen { endpoint, .. } = &transports[1] else {
            panic!("expected a listen transport");
        };
        let port = endpoint.local_addr().unwrap().port();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
            .await
            .unwrap();

        let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_address = client_socket.local_addr().unwrap();
        let server = (Ipv4Addr::LOCALHOST, port);
        let mut tunnel = Tunn::new(client_private, server_public, None, None, 5, None);
        let mut received = vec![0_u8; 2048];
        let mut output = vec![0_u8; 2048];
        let TunnResult::WriteToNetwork(initiation) =
            tunnel.format_handshake_initiation(&mut output, false)
        else {
            panic!("expected a handshake initiation");
        };
        client_socket.send_to(initiation, server).await.unwrap();
        let length =
            tokio::time::timeout(Duration::from_secs(5), client_socket.recv(&mut received))
                .await
                .unwrap()
                .unwrap();
        if let TunnResult::WriteToNetwork(keepalive) =
            tunnel.decapsulate(None, &received[..length], &mut output)
        {
            client_socket.send_to(keepalive, server).await.unwrap();
        }
        let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&peer_udp_request(), &mut output)
        else {
            panic!("expected an encrypted peer packet");
        };
        client_socket.send_to(data, server).await.unwrap();

        let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
            .await
            .unwrap()
            .unwrap();
        let datagram = tokio::time::timeout(Duration::from_secs(5), io.udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(datagram.flow.source, "192.0.2.1:40000".parse().unwrap());
        assert_eq!(datagram.payload, b"ping");
        io.replies
            .send_udp_reply(datagram.flow, b"pong")
            .await
            .unwrap();
        let reply = loop {
            let length =
                tokio::time::timeout(Duration::from_secs(5), client_socket.recv(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
            if let TunnResult::WriteToTunnelV4(packet, _) =
                tunnel.decapsulate(None, &received[..length], &mut output)
            {
                break packet.to_vec();
            }
        };
        let reply = crate::runtime::capture::tun_tcp::parse_ipv4_udp_packet(&reply)
            .unwrap()
            .unwrap();
        assert_eq!(reply.flow.destination, datagram.flow.source);
        assert_eq!(reply.payload, b"pong");

        let runtime = session.runtime.lock().unwrap();
        assert_eq!(runtime.peers[0].transport, "listen");
        assert_eq!(runtime.peers[0].transport_endpoint, None);
        assert_eq!(
            runtime.peers[1].transport_endpoint,
            Some(client_address.to_string())
        );
    }

    #[test]
    fn listen_port_allows_peers_without_endpoints() {
        let section = |extra: &str, peers: &str| {
            profile(&format!(
                "private-key = {}\nself-ip = 192.0.2.2\n{extra}peer = {peers}",
                key(1)
            ))
        };
        let dynamic = format!("(public-key = {}, allowed-ips = 192.0.2.0/24)", key(2));
        let config =
            config_from_profile(&section("listen-port = 51820\n", &dynamic), "test").unwrap();
        assert!(config.peer_access());
        assert_eq!(config.peers[0].keepalive, Some(PEER_ACCESS_KEEPALIVE));
        assert_eq!(config.transport_underlying(Some("Proxy")), None);
        assert_eq!(config.transport_underlying(None), None);
        let status = configured_runtime_status(&config, true);
        assert_eq!(status.transport, "listen");
        assert_eq!(status.peers[0].endpoint, "dynamic");

        let other =
            config_from_profile(&section("listen-port = 51821\n", &dynamic), "test").unwrap();
        assert_ne!(other.identity_digest, config.identity_digest);
        assert_ne!(other.history_fingerprint(), config.history_fingerprint());

        let fixed = format!(
            "(public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)",
            key(2)
        );
        let outbound = config_from_profile(&section("", &fixed), "test").unwrap();
        assert_eq!(outbound.transport_underlying(Some("Proxy")), Some("Proxy"));
        assert_eq!(outbound.transport_underlying(Some("DIRECT")), None);
        assert_eq!(
            outbound.transport_underlying(Some("direct")),
            Some("direct")
        );

        for (extra, peers, expected) in [
            (
                "",
                dynamic.clone(),
                "A WireGuard peer without endpoint requires listen-port.",
            ),
            (
                "listen-port = 65536\n",
                dynamic.clone(),
                "listen-port must be between 0 and 65535.",
            ),
            (
                "listen-port = -1\n",
                dynamic.clone(),
                "listen-port must be between 0 and 65535.",
            ),
            (
                "listen-port = 51820\n",
                format!("{dynamic}, {fixed}"),
                "WireGuard peers sharing a listen-port must have distinct public keys.",
            ),
            (
                "listen-port = 51820\nlisten-port = 51821\n",
                dynamic.clone(),
                "duplicate WireGuard listen-port",
            ),
        ] {
            let error = config_from_profile(&section(extra, &peers), "test").unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "unexpected error: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn peer_access_delivers_peer_datagrams_and_encrypts_replies() {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([3_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([4_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             allow-peer-access = true\n\
             peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 198.51.100.0/24\", endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();

        let request = peer_udp_request();

        let server = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 78, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
            let TunnResult::WriteToNetwork(response) =
                tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
            else {
                panic!("expected a handshake response");
            };
            server_socket.send_to(response, client).await.unwrap();
            let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
            let _ = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
            let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&request, &mut output) else {
                panic!("expected an encrypted peer packet");
            };
            server_socket.send_to(data, client).await.unwrap();
            loop {
                let (length, _) = tokio::time::timeout(
                    Duration::from_secs(5),
                    server_socket.recv_from(&mut received),
                )
                .await
                .unwrap()
                .unwrap();
                if let TunnResult::WriteToTunnelV4(packet, _) =
                    tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
                {
                    return packet.to_vec();
                }
            }
        });

        let (attached, inbound_io) = tokio::sync::oneshot::channel();
        let handler: Arc<dyn PeerInboundHandler> =
            Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
        let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
        let metrics = RuntimeMetrics::new();
        let transports = prepare_direct_transports(&config, None, metrics)
            .await
            .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
            .await
            .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();
        let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(io.local_addresses, vec![IpAddr::from([192, 0, 2, 2])]);
        let datagram = tokio::time::timeout(Duration::from_secs(5), io.udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(datagram.flow.source, "192.0.2.1:40000".parse().unwrap());
        assert_eq!(
            datagram.flow.destination,
            "198.51.100.1:5353".parse().unwrap()
        );
        assert_eq!(datagram.payload, b"ping");
        io.replies
            .send_udp_reply(datagram.flow, b"pong")
            .await
            .unwrap();

        let reply = server.await.unwrap();
        let reply = crate::runtime::capture::tun_tcp::parse_ipv4_udp_packet(&reply)
            .unwrap()
            .unwrap();
        assert_eq!(reply.flow.source, datagram.flow.destination);
        assert_eq!(reply.flow.destination, datagram.flow.source);
        assert_eq!(reply.payload, b"pong");
        drop(session);
    }

    #[tokio::test]
    async fn refused_peer_port_fails_right_away() {
        use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([5_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([6_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();

        // The peer answers every SYN with a reset, like a host with nothing
        // listening on the port.
        let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer_syns = Arc::clone(&syns);
        let peer = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 79, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            loop {
                let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
                match tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output) {
                    TunnResult::WriteToNetwork(data) => {
                        server_socket.send_to(data, client).await.unwrap();
                        let mut flush = vec![0_u8; 2048];
                        while let TunnResult::WriteToNetwork(data) =
                            tunnel.decapsulate(None, &[], &mut flush)
                        {
                            server_socket.send_to(data, client).await.unwrap();
                        }
                    }
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                            continue;
                        };
                        if !(tcp.syn() && !tcp.ack()) {
                            continue;
                        }
                        peer_syns.fetch_add(1, Ordering::AcqRel);
                        let from = std::net::SocketAddrV4::new(ip.dst_addr(), tcp.dst_port());
                        let to = std::net::SocketAddrV4::new(ip.src_addr(), tcp.src_port());
                        let reset = tcp_segment(
                            from,
                            to,
                            TcpControl::Rst,
                            0,
                            Some((tcp.seq_number().0 as u32).wrapping_add(1)),
                        );
                        let mut sealed = vec![0_u8; 2048];
                        if let TunnResult::WriteToNetwork(data) =
                            tunnel.encapsulate(&reset, &mut sealed)
                        {
                            server_socket.send_to(data, client).await.unwrap();
                        }
                    }
                    _ => {}
                }
            }
        });

        let metrics = RuntimeMetrics::new();
        let transports = prepare_direct_transports(&config, None, metrics)
            .await
            .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let error = session
            .connect("192.0.2.1", 19_080, Duration::from_secs(10))
            .await
            .err()
            .expect("a refused port must fail");
        let elapsed = started.elapsed();
        peer.abort();
        assert!(
            elapsed < Duration::from_secs(3),
            "refusal took {elapsed:?}: {error:#}"
        );
        assert!(
            format!("{error:#}").contains("Connection refused"),
            "{error:#}"
        );
        assert_eq!(
            syns.load(Ordering::Acquire),
            1,
            "a refusal must not be retried"
        );
        drop(session);
    }

    fn tcp_segment(
        source: std::net::SocketAddrV4,
        destination: std::net::SocketAddrV4,
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
    ) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};
        let tcp = TcpRepr {
            src_port: source.port(),
            dst_port: destination.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|ack| smoltcp::wire::TcpSeqNumber(ack as i32)),
            window_len: 64_240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip = Ipv4Repr {
            src_addr: *source.ip(),
            dst_addr: *destination.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let checksums = ChecksumCapabilities::default();
        let mut packet = vec![0; ip.buffer_len() + tcp.buffer_len()];
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
            &IpAddress::Ipv4(*source.ip()),
            &IpAddress::Ipv4(*destination.ip()),
            &checksums,
        );
        packet
    }

    fn peer_tcp_segment(
        destination: std::net::SocketAddrV4,
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
    ) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let tcp = TcpRepr {
            src_port: 40_000,
            dst_port: destination.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|ack| smoltcp::wire::TcpSeqNumber(ack as i32)),
            window_len: 64_240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip = Ipv4Repr {
            src_addr: source,
            dst_addr: *destination.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let checksums = ChecksumCapabilities::default();
        let mut packet = vec![0; ip.buffer_len() + tcp.buffer_len()];
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
            &IpAddress::Ipv4(source),
            &IpAddress::Ipv4(*destination.ip()),
            &checksums,
        );
        packet
    }

    #[tokio::test]
    async fn peer_access_accepts_tcp_dns_to_the_session_address() {
        use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([3_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([4_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             allow-peer-access = true\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        let dns: std::net::SocketAddrV4 = "192.0.2.2:53".parse().unwrap();

        let server = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 78, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
            let TunnResult::WriteToNetwork(response) =
                tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
            else {
                panic!("expected a handshake response");
            };
            server_socket.send_to(response, client).await.unwrap();
            let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
            let _ = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
            let syn = peer_tcp_segment(dns, TcpControl::Syn, 1_000, None);
            let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&syn, &mut output) else {
                panic!("expected an encrypted SYN");
            };
            server_socket.send_to(data, client).await.unwrap();
            let syn_ack_seq = loop {
                let (length, _) = tokio::time::timeout(
                    Duration::from_secs(5),
                    server_socket.recv_from(&mut received),
                )
                .await
                .expect("the session address must answer the SYN")
                .unwrap();
                if let TunnResult::WriteToTunnelV4(packet, _) =
                    tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
                {
                    let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(!tcp.rst(), "the session address reset TCP DNS");
                    if tcp.syn() && tcp.ack() {
                        assert_eq!(tcp.src_port(), 53);
                        break tcp.seq_number().0 as u32;
                    }
                }
            };
            let ack = peer_tcp_segment(
                dns,
                TcpControl::None,
                1_001,
                Some(syn_ack_seq.wrapping_add(1)),
            );
            let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&ack, &mut output) else {
                panic!("expected an encrypted ACK");
            };
            server_socket.send_to(data, client).await.unwrap();
            (server_socket, tunnel)
        });

        let (attached, inbound_io) = tokio::sync::oneshot::channel();
        let handler: Arc<dyn PeerInboundHandler> =
            Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
        let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
        let metrics = RuntimeMetrics::new();
        let transports = prepare_direct_transports(&config, None, metrics)
            .await
            .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
            .await
            .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();
        let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
            .await
            .unwrap()
            .unwrap();
        let _peer = server.await.unwrap();
        let connection = tokio::time::timeout(Duration::from_secs(5), io.tcp.recv())
            .await
            .expect("TCP DNS to the session address must reach the peer handler")
            .unwrap();
        assert_eq!(connection.source, "192.0.2.1:40000".parse().unwrap());
        assert_eq!(connection.destination, SocketAddr::V4(dns));
        drop(session);
    }

    #[test]
    fn packet_diagnostics_decode_wireguard_header_fields() {
        let mut packet = vec![0_u8; 16];
        packet[..4].copy_from_slice(&4_u32.to_le_bytes());
        packet[4..8].copy_from_slice(&0x0102_0304_u32.to_le_bytes());
        packet[8..16].copy_from_slice(&42_u64.to_le_bytes());
        assert_eq!(
            packet_diagnostics(&packet),
            (Some(4), Some(0x0102_0304), Some(42))
        );
        assert_eq!(packet_diagnostics(&packet[..3]), (None, None, None));
    }

    #[test]
    fn accepts_hex_keys_and_base64_client_id() {
        let source = profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.2\npeer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = [2001:db8::1]:51820, client-id = AQID)",
            "01".repeat(32),
            "02".repeat(32),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        assert_eq!(config.peers[0].client_id, Some([1, 2, 3]));
        assert_eq!(config.peers[0].endpoint_host, "2001:db8::1");
    }

    #[test]
    fn peer_access_defaults_keepalive_and_changes_identity() {
        let section = |extra: &str, keepalive: &str| {
            profile(&format!(
                "private-key = {}\nself-ip = 192.0.2.2\n{extra}peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820{keepalive}), (public-key = {}, allowed-ips = 198.51.100.0/24, endpoint = 203.0.113.3:51820, keepalive = 0)",
                key(1),
                key(2),
                key(3),
            ))
        };
        let plain = config_from_profile(&section("", ""), "test").unwrap();
        assert!(!plain.peer_access());
        assert_eq!(plain.peers[0].keepalive, None);
        assert_eq!(plain.peers[1].keepalive, None);

        for key in ["allow-peer-access", "accept-incoming"] {
            let config =
                config_from_profile(&section(&format!("{key} = true\n"), ""), "test").unwrap();
            assert!(config.peer_access());
            assert_eq!(config.peers[0].keepalive, Some(PEER_ACCESS_KEEPALIVE));
            assert_eq!(config.peers[1].keepalive, None);
            assert_ne!(config.identity_digest, plain.identity_digest);
            assert_ne!(config.history_fingerprint(), plain.history_fingerprint());
        }
        let explicit = config_from_profile(
            &section("allow-peer-access = true\n", ", keepalive = 10"),
            "test",
        )
        .unwrap();
        assert_eq!(explicit.peers[0].keepalive, Some(10));

        let disabled =
            config_from_profile(&section("allow-peer-access = false\n", ""), "test").unwrap();
        assert!(!disabled.peer_access());
        assert_eq!(disabled.identity_digest, plain.identity_digest);
        assert_eq!(disabled.history_fingerprint(), plain.history_fingerprint());

        let error = config_from_profile(
            &section("allow-peer-access = true\naccept-incoming = true\n", ""),
            "test",
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("allow-peer-access"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn rejects_incomplete_or_unroutable_sections() {
        for (section, expected) in [
            (
                format!(
                    "private-key = {}\npeer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = proxy.example.test:51820)",
                    key(1),
                    key(2)
                ),
                "requires self-ip",
            ),
            (
                format!(
                    "private-key = {}\nself-ip = 10.0.0.2\nmtu = 1500\npeer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = proxy.example.test:51820)",
                    key(1),
                    key(2)
                ),
                "mtu must be between",
            ),
            (
                format!(
                    "private-key = {}\nself-ip = 10.0.0.2\ndns-server = 192.0.2.53\npeer = (public-key = {}, allowed-ips = 10.0.0.0/8, endpoint = proxy.example.test:51820)",
                    key(1),
                    key(2)
                ),
                "not covered",
            ),
        ] {
            let error = config_from_profile(&profile(&section), "test").unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "unexpected error: {error:#}"
            );
        }
    }

    #[test]
    fn parses_dns_answer_and_truncation() {
        let id = 0x1234;
        let query = build_dns_query(id, "origin.example.test", 1).unwrap();
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[203, 0, 113, 9]);
        assert!(
            parse_address_response(&query, &response, true)
                .unwrap()
                .is_none()
        );
        response[2] &= !2;
        let parsed = parse_address_response(&query, &response, false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.ips, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(parsed.ttl, Some(Duration::from_secs(60)));
    }

    #[test]
    fn layer3_ecn_clear_preserves_dscp_and_ipv4_checksum() {
        let mut packet = vec![0_u8; 20];
        packet[0] = 0x45;
        packet[1] = 0xbb; // DSCP 0x2e + CE
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        let checksum = ipv4_checksum(&packet);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());

        let preserved = normalize_layer3_ecn(bytes::Bytes::from(packet.clone()), EcnMode::On);
        assert_eq!(preserved[1], 0xbb);

        let cleared = normalize_layer3_ecn(bytes::Bytes::from(packet), EcnMode::Auto);
        assert_eq!(cleared[1], 0xb8);
        assert_eq!(ipv4_checksum(&cleared), 0);
    }

    #[test]
    fn layer3_ecn_clear_preserves_ipv6_dscp() {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x6a;
        packet[1] = 0xf3; // traffic class 0xaf: DSCP 0x2b + CE
        let cleared = normalize_layer3_ecn(bytes::Bytes::from(packet), EcnMode::Off);
        assert_eq!(cleared[0], 0x6a);
        assert_eq!(cleared[1], 0xc3);
    }

    fn ipv4_udp_packet(identification: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&identification.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 2]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 1]);
        packet[20..].copy_from_slice(payload);
        let checksum = ipv4_checksum(&packet);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn fragments_oversized_ipv4_and_ipv6_packets_independently() {
        let ids = AtomicU32::new(7);
        let small = ipv4_udp_packet(1, &[0x11; 40]);
        assert_eq!(
            fragment_inner_packet(&small, 1280, &ids).unwrap(),
            vec![small]
        );

        let first = ipv4_udp_packet(0x1111, &(0u8..200).collect::<Vec<_>>());
        let second = ipv4_udp_packet(0x2222, &[0x5a; 200]);
        let first_frags = fragment_inner_packet(&first, 80, &ids).unwrap();
        let second_frags = fragment_inner_packet(&second, 80, &ids).unwrap();
        assert!(first_frags.len() >= 3);
        assert!(second_frags.len() >= 3);
        assert_eq!(&first_frags[0][4..6], &0x1111u16.to_be_bytes());
        assert_eq!(&second_frags[0][4..6], &0x2222u16.to_be_bytes());
        assert_ne!(first_frags[0][20..], second_frags[0][20..]);
        let rebuilt: Vec<u8> = first_frags
            .iter()
            .flat_map(|fragment| fragment[20..].iter().copied())
            .collect();
        assert_eq!(rebuilt, first[20..]);
        assert_eq!(
            u16::from_be_bytes([first_frags[0][6], first_frags[0][7]]) & 0x2000,
            0x2000
        );
        assert_eq!(
            u16::from_be_bytes([
                first_frags.last().unwrap()[6],
                first_frags.last().unwrap()[7]
            ]) & 0x2000,
            0
        );
        assert_eq!(ipv4_checksum(&first_frags[0]), 0);
        assert_eq!(ipv4_checksum(&second_frags[1]), 0);

        let v6_a = ipv6_udp_packet(&(0u8..180).collect::<Vec<_>>());
        let v6_b = ipv6_udp_packet(&[0xa5; 180]);
        let a_frags = fragment_inner_packet(&v6_a, 80, &ids).unwrap();
        let b_frags = fragment_inner_packet(&v6_b, 80, &ids).unwrap();
        assert!(a_frags.len() >= 3);
        assert!(b_frags.len() >= 3);
        assert_eq!(&a_frags[0][44..48], &7u32.to_be_bytes());
        assert_eq!(&b_frags[0][44..48], &8u32.to_be_bytes());
        assert_eq!(a_frags[0][6], 44);
        assert_eq!(a_frags[0][40], 17);
        assert_ne!(a_frags[0][48..], b_frags[0][48..]);
        let mut rebuilt = a_frags[0][48..].to_vec();
        for fragment in &a_frags[1..] {
            rebuilt.extend_from_slice(&fragment[48..]);
        }
        assert_eq!(rebuilt, v6_a[40..]);
    }

    #[test]
    fn concurrent_fragmentation_does_not_mix_packet_identity() {
        let ids = Arc::new(AtomicU32::new(1));
        let handles: Vec<_> = (0..16)
            .map(|index| {
                let ids = Arc::clone(&ids);
                std::thread::spawn(move || {
                    let ipv4 = ipv4_udp_packet(0x1000 + index, &vec![index as u8; 400]);
                    let ipv6 = ipv6_udp_packet(&vec![0x80 | index as u8; 400]);
                    let ipv4_frags = fragment_inner_packet(&ipv4, 128, &ids).unwrap();
                    let ipv6_frags = fragment_inner_packet(&ipv6, 128, &ids).unwrap();
                    assert!(ipv4_frags.iter().all(|fragment| {
                        fragment[4..6] == (0x1000u16 + index).to_be_bytes()
                            && fragment[20..].iter().all(|byte| *byte == index as u8)
                    }));
                    assert!(ipv6_frags.iter().all(|fragment| {
                        fragment[48..]
                            .iter()
                            .all(|byte| *byte == (0x80 | index as u8))
                    }));
                    (ipv4_frags.len(), ipv6_frags.len())
                })
            })
            .collect();
        for handle in handles {
            let (ipv4_len, ipv6_len) = handle.join().unwrap();
            assert!(ipv4_len > 1);
            assert!(ipv6_len > 1);
        }
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
    ))]
    #[tokio::test]
    async fn direct_handshake_uses_af41_without_marking_tunnel_data() {
        let receiver = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket2::SockRef::from(&receiver)
            .set_recv_tos_v4(true)
            .unwrap();
        let endpoint = receiver.local_addr().unwrap();
        let received = tokio::task::spawn_blocking(move || {
            [
                receive_ipv4_traffic_class(&receiver),
                receive_ipv4_traffic_class(&receiver),
            ]
        });

        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender.connect(endpoint).await.unwrap();
        sender.set_tos_v4(0x20).unwrap();
        let metrics = RuntimeMetrics::new();
        let metered = metrics.meter_udp_socket(&sender);
        send_direct_peer_packet(&metered, &[1, 0, 0, 0])
            .await
            .unwrap();
        assert_eq!(sender.tos_v4().unwrap(), 0x20);
        send_direct_peer_packet(&metered, &[4, 0, 0, 0])
            .await
            .unwrap();

        assert_eq!(
            received.await.unwrap(),
            [HANDSHAKE_TRAFFIC_CLASS as u8, 0x20]
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            metrics.interface_traffic_snapshot().interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: 8,
                    received_bytes: 0
                },
            )]
        );
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
    ))]
    fn receive_ipv4_traffic_class(socket: &std::net::UdpSocket) -> u8 {
        use std::os::fd::AsRawFd;

        let mut payload = [0_u8; 64];
        let mut control = [0_usize; 8];
        let mut vector = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: all pointers in `message` refer to live, writable local
        // buffers for the duration of the blocking recvmsg call.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        #[cfg(all(
            any(target_os = "android", target_os = "linux"),
            not(target_env = "musl")
        ))]
        {
            message.msg_controllen = std::mem::size_of_val(&control);
        }
        #[cfg(any(
            target_env = "musl",
            not(any(target_os = "android", target_os = "linux"))
        ))]
        {
            message.msg_controllen = std::mem::size_of_val(&control).try_into().unwrap();
        }
        // SAFETY: the socket descriptor and msghdr remain valid for the call.
        let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
        assert!(
            received > 0,
            "receive marked UDP packet: {}",
            io::Error::last_os_error()
        );
        // SAFETY: libc validates the recorded control length and each call is
        // bounded by the control buffer stored in `message`.
        let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        while !header.is_null() {
            // SAFETY: `header` came from the CMSG traversal helpers above.
            let matches = unsafe {
                (*header).cmsg_level == libc::IPPROTO_IP
                    && matches!((*header).cmsg_type, libc::IP_TOS | libc::IP_RECVTOS)
            };
            if matches {
                // SAFETY: an IP_TOS control message contains at least one byte.
                return unsafe { *libc::CMSG_DATA(header).cast::<u8>() };
            }
            // SAFETY: same bounded traversal invariant as CMSG_FIRSTHDR.
            header = unsafe { libc::CMSG_NXTHDR(&message, header) };
        }
        panic!("received UDP packet without IP_TOS metadata");
    }

    #[test]
    fn session_pool_stays_bounded_and_prefers_idle_entries() {
        let active = Arc::new(());
        let active_lease = Arc::clone(&active);
        let mut pool = HashMap::from([("active", active), ("idle", Arc::new(()))]);

        insert_bounded_session(&mut pool, "new", Arc::new(()), 2);

        assert_eq!(pool.len(), 2);
        assert!(pool.contains_key("active"));
        assert!(pool.contains_key("new"));
        assert!(!pool.contains_key("idle"));
        drop(active_lease);

        let first = Arc::new(());
        let second = Arc::new(());
        let _first_lease = Arc::clone(&first);
        let _second_lease = Arc::clone(&second);
        let third = Arc::new(());
        let _third_lease = Arc::clone(&third);
        let mut all_active =
            HashMap::from([("first", first), ("second", second), ("third", third)]);
        insert_bounded_session(&mut all_active, "new", Arc::new(()), 2);
        assert_eq!(all_active.len(), 2);
        assert!(all_active.contains_key("new"));
    }

    fn ipv4_checksum(packet: &[u8]) -> u16 {
        let mut sum = 0_u32;
        for chunk in packet[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}
