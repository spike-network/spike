//! Outbound connectors: DIRECT, REJECT, HTTP, SOCKS5, Shadowsocks, Trojan.

pub(crate) mod anytls;
pub(crate) mod brutal;
pub(crate) mod connect_udp;
pub(crate) mod external;
mod gecko;
pub(crate) mod h2_connect;
pub(crate) mod h3_connect;
pub(crate) mod hysteria2;
pub(crate) mod pool_metrics;
pub(crate) mod port_hopping;
pub(crate) mod proxy_headers;
pub(crate) mod quic_session;
pub(crate) mod quinn_datagram;
mod salamander;
pub(crate) mod shadow_tls;
mod simple_obfs;
mod sip003;
pub(crate) mod snell;
pub(crate) mod ss;
pub(crate) mod ssh;
pub(crate) mod tailscale;
pub(crate) mod tcp_retransmission;
pub(crate) mod trojan;
pub(crate) mod tuic;
pub(crate) mod vmess;
pub(crate) mod wireguard;
mod ws;

use crate::runtime::dns::DnsResolver;
use crate::runtime::outbound::hysteria2::Hy2Config;
use crate::runtime::outbound::port_hopping::PortHoppingConfig;
use crate::runtime::outbound::ss::SsMethod;
use crate::runtime::outbound::tuic::TuicConfig;
use crate::runtime::outbound::vmess::VmessSecurity;
use crate::runtime::stream::AnyStream;
use crate::runtime::udp_relay::PolicyDatagram;
use anyhow::{Context, Result, bail};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::{HashSet, VecDeque};
use std::ffi::CString;
use std::future::Future;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket, lookup_host};

/// Defensive ceiling for addresses retained from one resolution and raced by
/// one TCP dial. Real DNS responses are normally much smaller; bounding this
/// list prevents a hostile response from multiplying rule scans and sockets.
pub(crate) const MAX_TCP_DIAL_CANDIDATES: usize = 32;

// Resolution happens before the final DIRECT leaf sees `DialOptions`. Retain
// one complete dial budget per address family so disabling IPv6 later does not
// leave only half of the IPv4 candidates from a mixed A/AAAA response.
const MAX_RESOLVED_ADDRESSES: usize = MAX_TCP_DIAL_CANDIDATES * 2;

const MAX_INTERFACE_NAME_BYTES: usize = 63;
const PREFERRED_FAMILY_FALLBACK_DELAY: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
#[error("{protocol} target dial rejected: {message}")]
struct TargetDialRejected {
    protocol: &'static str,
    message: String,
}

pub(crate) fn target_dial_rejected(
    protocol: &'static str,
    message: impl Into<String>,
) -> anyhow::Error {
    TargetDialRejected {
        protocol,
        message: message.into(),
    }
    .into()
}

pub(crate) fn is_target_dial_rejection(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<TargetDialRejected>())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum IpVersion {
    #[default]
    Dual,
    V4Only,
    V6Only,
    PreferV4,
    PreferV6,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum EcnMode {
    #[default]
    Auto,
    On,
    Off,
}

impl EcnMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "yes" | "1" => Ok(Self::On),
            "off" | "false" | "no" | "0" => Ok(Self::Off),
            value => bail!("invalid ecn `{value}`; expected auto, on, or off"),
        }
    }

    /// ECN is enabled by default for QUIC transports. Quinn validates peer
    /// feedback and disables marking automatically when the path mangles it.
    pub(crate) fn enables_quic(self) -> bool {
        self != Self::Off
    }

    /// Userspace layer-3 transports retain their conservative default: ECN
    /// must be requested explicitly because their embedded TCP stacks do not
    /// all negotiate or merge ECN markings yet.
    pub(crate) fn enables_layer3(self) -> bool {
        self == Self::On
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockQuicMode {
    #[default]
    Auto,
    On,
    Off,
}

impl BlockQuicMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "yes" | "1" => Ok(Self::On),
            "off" | "false" | "no" | "0" => Ok(Self::Off),
            value => bail!("invalid block-quic `{value}`; expected auto, on, or off"),
        }
    }
}

impl IpVersion {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "dual" => Ok(Self::Dual),
            "v4-only" => Ok(Self::V4Only),
            "v6-only" => Ok(Self::V6Only),
            "prefer-v4" => Ok(Self::PreferV4),
            "prefer-v6" => Ok(Self::PreferV6),
            value => bail!(
                "invalid ip-version `{value}`; expected dual, v4-only, v6-only, prefer-v4, or prefer-v6"
            ),
        }
    }

    fn effective(self, global_ipv6: bool) -> Self {
        match (self, global_ipv6) {
            (Self::Dual, false) => Self::V4Only,
            (Self::Dual, true) => Self::Dual,
            (configured, _) => configured,
        }
    }

    pub(crate) fn allows(self, address: IpAddr, global_ipv6: bool) -> bool {
        let effective = self.effective(global_ipv6);
        match self {
            Self::Dual if effective == Self::V4Only => address.is_ipv4(),
            Self::V4Only => address.is_ipv4(),
            Self::V6Only => address.is_ipv6(),
            Self::Dual | Self::PreferV4 | Self::PreferV6 => true,
        }
    }

    fn preferred_ipv6(self) -> Option<bool> {
        match self {
            Self::PreferV4 => Some(false),
            Self::PreferV6 => Some(true),
            Self::Dual | Self::V4Only | Self::V6Only => None,
        }
    }
}

/// Per-policy physical interface binding carried to TCP, UDP, and DNS dials.
///
/// A fixed-size representation keeps [`DialOptions`] cheap and `Copy`, which
/// matters because those options cross every protocol connector. Interface
/// availability is deliberately checked when each socket is created: links
/// may disappear and return during a long-running process.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceBinding {
    name: [u8; MAX_INTERFACE_NAME_BYTES],
    len: u8,
    allow_other: bool,
    dns_follow: bool,
}

impl std::fmt::Debug for InterfaceBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InterfaceBinding")
            .field("name", &self.name())
            .field("allow_other", &self.allow_other)
            .field("dns_follow", &self.dns_follow)
            .finish()
    }
}

impl InterfaceBinding {
    pub fn new(name: &str, allow_other: bool, dns_follow: bool) -> Result<Self> {
        let name = name.trim();
        if name.is_empty() {
            bail!("interface must not be empty");
        }
        if name.as_bytes().contains(&0) {
            bail!("interface name must not contain NUL bytes");
        }
        if name.len() > MAX_INTERFACE_NAME_BYTES {
            bail!(
                "interface name is too long ({} bytes; maximum {MAX_INTERFACE_NAME_BYTES})",
                name.len()
            );
        }
        let mut bytes = [0_u8; MAX_INTERFACE_NAME_BYTES];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self {
            name: bytes,
            len: name.len() as u8,
            allow_other,
            dns_follow,
        })
    }

    pub fn name(&self) -> &str {
        // `new` copies a Rust UTF-8 string without transformation.
        std::str::from_utf8(&self.name[..usize::from(self.len)])
            .expect("stored interface name must remain UTF-8")
    }

    pub fn allow_other(&self) -> bool {
        self.allow_other
    }

    pub fn dns_follow(&self) -> bool {
        self.dns_follow
    }
}

/// Shared socket and connection options.
#[derive(Debug, Clone, Copy)]
pub struct DialOptions {
    /// When false, only connect to IPv4 addresses for hostname targets.
    pub ipv6: bool,
    /// Prefer OS hosts file mappings before DNS when true.
    pub read_etc_hosts: bool,
    /// Maximum time allowed for TCP connect + handshake.
    pub timeout: Duration,
    /// Optional physical interface selected by the concrete leaf policy.
    pub interface: Option<InterfaceBinding>,
    /// Address-family behavior for sockets created by this policy leaf.
    pub ip_version: IpVersion,
    /// Enable client-side TCP Fast Open for newly created TCP sockets.
    pub tfo: bool,
    /// Optional IPv4 TOS / IPv6 traffic-class byte.
    pub tos: Option<u8>,
    pub ecn: EcnMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PhysicalDialIdentity {
    ipv6: bool,
    read_etc_hosts: bool,
    interface: Option<InterfaceBinding>,
    ip_version: IpVersion,
    tfo: bool,
    tos: Option<u8>,
    ecn: EcnMode,
}

pub(crate) fn finish_pending_write(
    pending: &mut Option<Vec<u8>>,
    buf: &[u8],
    protocol: &str,
) -> std::io::Result<usize> {
    let plain = pending
        .as_ref()
        .expect("pending plaintext exists for completed write");
    if !buf.starts_with(plain) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{protocol} write buffer changed while a previous write was pending"),
        ));
    }
    let accepted = plain.len();
    *pending = None;
    Ok(accepted)
}

pub(crate) fn terminate_child_in_background(
    mut child: tokio::process::Child,
    process_group_id: Option<i32>,
) {
    #[cfg(unix)]
    if let Some(process_group_id) = process_group_id {
        // The child remains owned until the reaper observes its exit, so the
        // PID/PGID cannot be reused before this group signal is issued.
        unsafe {
            libc::kill(-process_group_id, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = process_group_id;
    let _ = child.start_kill();

    match child_reaper().try_send(child) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(child))
        | Err(std::sync::mpsc::TrySendError::Disconnected(child)) => {
            let _ = std::thread::Builder::new()
                .name("spike-child-reaper-overflow".into())
                .spawn(move || reap_child_blocking(child));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_child_parent_death_signal(command: &mut tokio::process::Command) {
    use std::os::unix::process::CommandExt;

    let parent_pid = i32::try_from(std::process::id()).expect("process ID fits Linux pid_t");
    // SAFETY: the closure only invokes async-signal-safe Linux syscalls between
    // fork and exec. Checking the parent after prctl closes the race where Spike
    // exits before the child installs its parent-death signal.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn configure_child_parent_death_signal(_command: &mut tokio::process::Command) {}

fn child_reaper() -> &'static std::sync::mpsc::SyncSender<tokio::process::Child> {
    static REAPER: std::sync::OnceLock<std::sync::mpsc::SyncSender<tokio::process::Child>> =
        std::sync::OnceLock::new();
    REAPER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::sync_channel(128);
        std::thread::Builder::new()
            .name("spike-child-reaper".into())
            .spawn(move || {
                while let Ok(child) = receiver.recv() {
                    reap_child_blocking(child);
                }
            })
            .expect("spawn child reaper thread");
        sender
    })
}

fn reap_child_blocking(mut child: tokio::process::Child) {
    for _ in 0..100 {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    let _ = child.try_wait();
}

#[cfg(test)]
mod pending_write_tests {
    use super::finish_pending_write;

    #[test]
    fn completed_pending_write_requires_the_original_plaintext() {
        let mut pending = Some(b"original".to_vec());
        let error = finish_pending_write(&mut pending, b"replacement", "test").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(pending.as_deref(), Some(b"original".as_slice()));

        assert_eq!(
            finish_pending_write(&mut pending, b"original-tail", "test").unwrap(),
            b"original".len()
        );
        assert!(pending.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_termination_is_handed_off_without_waiting() {
        let child = tokio::process::Command::new("sh")
            .args(["-c", "sleep 10"])
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let started = std::time::Instant::now();
        super::terminate_child_in_background(child, None);
        assert!(started.elapsed() < std::time::Duration::from_millis(100));

        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } == -1 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("child reaper did not collect process {pid}");
    }
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            ipv6: false,
            read_etc_hosts: true,
            timeout: Duration::from_secs(10),
            interface: None,
            ip_version: IpVersion::Dual,
            tfo: false,
            tos: None,
            ecn: EcnMode::Auto,
        }
    }
}

impl DialOptions {
    pub(crate) fn physical_identity(self) -> PhysicalDialIdentity {
        PhysicalDialIdentity {
            ipv6: self.ipv6,
            read_etc_hosts: self.read_etc_hosts,
            interface: self.interface,
            ip_version: self.ip_version,
            tfo: self.tfo,
            tos: self.tos,
            ecn: self.ecn,
        }
    }

    pub fn with_interface(mut self, interface: Option<InterfaceBinding>) -> Self {
        self.interface = interface;
        self
    }

    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.ip_version = ip_version;
        self
    }

    pub fn with_tcp_settings(self, tfo: bool, tos: Option<u8>) -> Self {
        self.with_socket_settings(tfo, tos)
    }

    /// Apply settings shared by physical sockets. TFO affects only TCP;
    /// traffic class applies to both TCP and UDP.
    pub fn with_socket_settings(mut self, tfo: bool, tos: Option<u8>) -> Self {
        self.tfo = tfo;
        self.tos = tos;
        self
    }

    pub fn with_ecn(mut self, ecn: EcnMode) -> Self {
        self.ecn = ecn;
        self
    }

    pub fn ipv6_enabled(self) -> bool {
        self.ip_version != IpVersion::V4Only && (self.ip_version != IpVersion::Dual || self.ipv6)
    }
}

/// Resolution state carried from routing to the final DIRECT leaf.
///
/// `Resolved([])` is intentionally distinct from `Unresolved`: the former
/// means the configured resolver was consulted and failed, so DIRECT must not
/// leak the hostname to the system resolver as a fallback.
#[derive(Clone, Default)]
pub(crate) enum ResolvedAddresses {
    #[default]
    Unresolved,
    Deferred(Arc<DnsResolver>),
    Resolved {
        addresses: Arc<[std::net::IpAddr]>,
        allow_selected_ipv6: bool,
    },
}

impl std::fmt::Debug for ResolvedAddresses {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved => formatter.write_str("Unresolved"),
            Self::Deferred(_) => formatter.write_str("Deferred(..)"),
            Self::Resolved { addresses, .. } => {
                formatter.debug_tuple("Resolved").field(addresses).finish()
            }
        }
    }
}

impl ResolvedAddresses {
    pub(crate) fn resolved(addresses: impl IntoIterator<Item = std::net::IpAddr>) -> Self {
        Self::Resolved {
            addresses: interleave_families_limited(
                addresses,
                std::net::IpAddr::is_ipv6,
                MAX_TCP_DIAL_CANDIDATES,
                MAX_RESOLVED_ADDRESSES,
            )
            .into(),
            allow_selected_ipv6: false,
        }
    }

    /// Preserve an endpoint family already selected by an upper-layer
    /// protocol while retaining an explicit leaf `ip-version` restriction.
    pub(crate) fn selected_endpoint(address: std::net::IpAddr) -> Self {
        Self::Resolved {
            addresses: Arc::from([address]),
            allow_selected_ipv6: address.is_ipv6(),
        }
    }

    pub(crate) fn deferred(resolver: Arc<DnsResolver>) -> Self {
        Self::Deferred(resolver)
    }

    pub(crate) fn is_unresolved(&self) -> bool {
        matches!(self, Self::Unresolved)
    }

    pub(crate) fn addresses(&self) -> Option<&[std::net::IpAddr]> {
        match self {
            Self::Unresolved | Self::Deferred(_) => None,
            Self::Resolved { addresses, .. } => Some(addresses),
        }
    }
}

/// Connect to `host:port`, optionally filtering out IPv6 results.
pub async fn tcp_connect(host: &str, port: u16, opts: DialOptions) -> Result<TcpStream> {
    tcp_connect_with_addresses(host, port, opts, ResolvedAddresses::Unresolved).await
}

/// Like [`tcp_connect`], with the explicit resolution state produced during
/// rule matching or encrypted-DNS endpoint bootstrap.
pub(crate) async fn tcp_connect_with_addresses(
    host: &str,
    port: u16,
    opts: DialOptions,
    resolved: ResolvedAddresses,
) -> Result<TcpStream> {
    let result =
        tokio::time::timeout(opts.timeout, tcp_connect_inner(host, port, opts, resolved)).await;
    match result {
        Ok(inner) => inner,
        Err(_) => bail!("connect {host}:{port} timed out after {:?}", opts.timeout),
    }
}

async fn tcp_connect_inner(
    host: &str,
    port: u16,
    opts: DialOptions,
    resolved: ResolvedAddresses,
) -> Result<TcpStream> {
    let (authoritative, allow_selected_ipv6) = match resolved {
        ResolvedAddresses::Unresolved => (None, false),
        ResolvedAddresses::Deferred(resolver) => {
            if let Some(binding) = opts.interface.filter(InterfaceBinding::dns_follow) {
                (
                    Some(
                        crate::runtime::dns::resolve_system_on_interface(
                            host,
                            opts.ipv6_enabled(),
                            binding,
                        )
                        .await?,
                    ),
                    false,
                )
            } else {
                (Some(resolver.resolve(host).await), false)
            }
        }
        ResolvedAddresses::Resolved {
            addresses,
            allow_selected_ipv6,
        } => (Some(addresses.to_vec()), allow_selected_ipv6),
    };
    let candidates = match authoritative {
        None => resolve_addresses(host, port, opts).await?,
        Some(addresses) => {
            let candidates = order_dial_candidates(
                addresses
                    .into_iter()
                    .filter(|ip| {
                        opts.ip_version
                            .allows(*ip, opts.ipv6 || allow_selected_ipv6)
                    })
                    .map(|ip| SocketAddr::new(ip, port)),
                opts.ip_version,
            );
            if candidates.is_empty() {
                bail!(
                    "configured resolution returned no usable addresses for {host}:{port} (ipv6={})",
                    opts.ipv6
                );
            }
            candidates
        }
    };
    connect_candidates(host, port, candidates, opts).await
}

async fn connect_candidates(
    host: &str,
    port: u16,
    candidates: Vec<SocketAddr>,
    opts: DialOptions,
) -> Result<TcpStream> {
    if candidates.is_empty() {
        bail!("no usable addresses for {host}:{port}");
    }
    let stream = race_candidates(
        candidates,
        opts.ip_version
            .preferred_ipv6()
            .map(|_| PREFERRED_FAMILY_FALLBACK_DELAY),
        |candidate| async move { (candidate, connect_tcp_candidate(candidate, opts).await) },
    )
    .await?;
    let _ = stream.set_nodelay(true);
    tcp_retransmission::record_stream(&stream);
    Ok(stream)
}

async fn connect_tcp_candidate(
    candidate: SocketAddr,
    opts: DialOptions,
) -> std::io::Result<TcpStream> {
    let socket = configured_tcp_socket(candidate, opts)?;
    socket.set_nonblocking(true)?;
    let socket = TcpSocket::from_std_stream(socket.into());
    let result = socket.connect(candidate).await;
    #[cfg(target_os = "macos")]
    if let Err(error) = &result
        && should_retry_macos_blocking_connect(candidate, error)
    {
        tracing::debug!(
            address = %candidate,
            "retrying local TCP connection with blocking connect after macOS rejected nonblocking connect"
        );
        return connect_tcp_candidate_blocking(candidate, opts).await;
    }
    result
}

fn configured_tcp_socket(
    candidate: SocketAddr,
    opts: DialOptions,
) -> std::io::Result<socket2::Socket> {
    let domain = if candidate.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    bind_socket_interface(&socket, candidate.is_ipv6(), opts.interface)?;
    apply_tcp_socket_settings(&socket, candidate.is_ipv6(), opts)?;
    Ok(socket)
}

#[cfg(target_os = "macos")]
fn should_retry_macos_blocking_connect(candidate: SocketAddr, error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::EHOSTUNREACH) && is_local_network_address(candidate.ip())
}

#[cfg(target_os = "macos")]
fn is_local_network_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private() || address.is_loopback() || address.is_link_local()
        }
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            address.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    }
}

#[cfg(target_os = "macos")]
async fn connect_tcp_candidate_blocking(
    candidate: SocketAddr,
    opts: DialOptions,
) -> std::io::Result<TcpStream> {
    let stream = tokio::task::spawn_blocking(move || {
        let socket = configured_tcp_socket(candidate, opts)?;
        socket.set_write_timeout(Some(opts.timeout.max(Duration::from_millis(1))))?;
        socket.connect(&socket2::SockAddr::from(candidate))?;
        socket.set_write_timeout(None)?;
        socket.set_nonblocking(true)?;
        Ok::<std::net::TcpStream, std::io::Error>(socket.into())
    })
    .await
    .map_err(|error| {
        std::io::Error::other(format!("blocking TCP connect task failed: {error}"))
    })??;
    TcpStream::from_std(stream)
}

fn apply_tcp_socket_settings(
    socket: &socket2::Socket,
    ipv6: bool,
    opts: DialOptions,
) -> std::io::Result<()> {
    if let Some(tos) = opts.tos {
        set_socket_tos(socket, ipv6, tos).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "set {} traffic class to {tos}: {error}",
                    if ipv6 { "IPv6" } else { "IPv4" }
                ),
            )
        })?;
    }
    if opts.tfo {
        enable_tcp_fast_open(socket).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "enable client TCP Fast Open: {error}; verify kernel TCP_FASTOPEN_CONNECT support"
                ),
            )
        })?;
    }
    Ok(())
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "cygwin",
    target_os = "illumos"
))]
fn set_socket_tos(socket: &socket2::Socket, ipv6: bool, tos: u8) -> std::io::Result<()> {
    if ipv6 {
        socket.set_tclass_v6(u32::from(tos))
    } else {
        socket.set_tos_v4(u32::from(tos))
    }
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "cygwin",
    target_os = "illumos"
)))]
fn set_socket_tos(_socket: &socket2::Socket, _ipv6: bool, _tos: u8) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IP traffic class is unsupported on this platform",
    ))
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn enable_tcp_fast_open(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let enabled: libc::c_int = 1;
    // SAFETY: the socket descriptor is live and `enabled` has the size passed
    // to `setsockopt` for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN_CONNECT,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn enable_tcp_fast_open(_socket: &socket2::Socket) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "client TCP Fast Open is currently implemented only on Linux",
    ))
}

/// Create a nonblocking UDP socket for the requested address family and apply
/// the leaf policy's physical interface binding before the wildcard bind.
pub(crate) fn bind_udp_socket_std(ipv6: bool, opts: DialOptions) -> Result<std::net::UdpSocket> {
    let domain = if ipv6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .context("create UDP socket")?;
    socket
        .set_nonblocking(true)
        .context("set UDP socket nonblocking")?;
    bind_socket_interface(&socket, ipv6, opts.interface)?;
    if let Some(tos) = opts.tos {
        set_socket_tos(&socket, ipv6, tos).map_err(|error| {
            anyhow::anyhow!(
                "set UDP {} traffic class to {tos}: {error}",
                if ipv6 { "IPv6" } else { "IPv4" }
            )
        })?;
    }
    let bind = if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind UDP socket {bind}"))?;
    Ok(socket.into())
}

pub(crate) fn bind_udp_socket(ipv6: bool, opts: DialOptions) -> Result<UdpSocket> {
    UdpSocket::from_std(bind_udp_socket_std(ipv6, opts)?)
        .context("register UDP socket with async runtime")
}

pub(crate) struct EcnUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    mode: EcnMode,
}

impl EcnUdpSocket {
    pub(crate) fn wrap(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        mode: EcnMode,
    ) -> Arc<dyn quinn::AsyncUdpSocket> {
        if !mode.enables_quic() {
            Arc::new(Self { inner, mode })
        } else {
            inner
        }
    }
}

impl std::fmt::Debug for EcnUdpSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EcnUdpSocket")
            .field("mode", &self.mode)
            .finish()
    }
}

impl quinn::AsyncUdpSocket for EcnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.inner.try_send(&quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        context: &mut std::task::Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        metadata: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.inner.poll_recv(context, buffers, metadata) {
            std::task::Poll::Ready(Ok(count)) => {
                for item in &mut metadata[..count] {
                    item.ecn = None;
                }
                std::task::Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn bind_socket_interface(
    socket: &socket2::Socket,
    ipv6: bool,
    binding: Option<InterfaceBinding>,
) -> std::io::Result<()> {
    let Some(binding) = binding else {
        return Ok(());
    };
    let Some(index) = interface_index(binding)? else {
        return Ok(());
    };
    bind_socket_interface_index(socket, ipv6, index).or_else(|error| {
        if binding.allow_other() && interface_became_unavailable(&error) {
            tracing::debug!(
                interface = binding.name(),
                %error,
                "configured interface disappeared; using the default route"
            );
            Ok(())
        } else {
            Err(std::io::Error::new(
                error.kind(),
                format!("bind socket to interface `{}`: {error}", binding.name()),
            ))
        }
    })
}

fn interface_index(binding: InterfaceBinding) -> std::io::Result<Option<NonZeroU32>> {
    #[cfg(unix)]
    {
        let name = CString::new(binding.name()).expect("validated interface name has no NUL");
        // SAFETY: `name` is a live, NUL-terminated C string for the duration
        // of the libc call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if let Some(index) = NonZeroU32::new(index) {
            return Ok(Some(index));
        }
        let error = std::io::Error::last_os_error();
        if binding.allow_other() {
            tracing::debug!(
                interface = binding.name(),
                %error,
                "configured interface is unavailable; using the default route"
            );
            return Ok(None);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "configured interface `{}` is unavailable: {error}",
                binding.name()
            ),
        ))
    }
    #[cfg(not(unix))]
    {
        if binding.allow_other() {
            return Ok(None);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "interface binding for `{}` is unsupported on this platform",
                binding.name()
            ),
        ))
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "illumos",
    target_os = "ios",
    target_os = "linux",
    target_os = "macos",
    target_os = "solaris",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "watchos"
))]
fn bind_socket_interface_index(
    socket: &socket2::Socket,
    ipv6: bool,
    index: NonZeroU32,
) -> std::io::Result<()> {
    if ipv6 {
        socket.bind_device_by_index_v6(Some(index))
    } else {
        socket.bind_device_by_index_v4(Some(index))
    }
}

#[cfg(not(any(
    target_os = "android",
    target_os = "illumos",
    target_os = "ios",
    target_os = "linux",
    target_os = "macos",
    target_os = "solaris",
    target_os = "tvos",
    target_os = "visionos",
    target_os = "watchos"
)))]
fn bind_socket_interface_index(
    _socket: &socket2::Socket,
    _ipv6: bool,
    _index: NonZeroU32,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "interface binding is unsupported on this platform",
    ))
}

fn interface_became_unavailable(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error
            .raw_os_error()
            .is_some_and(|code| code == libc::ENODEV || code == libc::ENXIO)
}

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

async fn race_candidates<T, Connect, Connecting>(
    candidates: Vec<SocketAddr>,
    alternate_family_delay: Option<Duration>,
    connect: Connect,
) -> std::io::Result<T>
where
    Connect: Fn(SocketAddr) -> Connecting,
    Connecting: Future<Output = (SocketAddr, std::io::Result<T>)>,
{
    let mut pending = candidates
        .into_iter()
        .take(MAX_TCP_DIAL_CANDIDATES)
        .collect::<Vec<_>>()
        .into_iter();
    let first = pending.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no TCP candidates")
    })?;
    let first_is_ipv6 = first.is_ipv6();
    let started = tokio::time::Instant::now();
    let mut attempts = FuturesUnordered::new();
    attempts.push(connect(first));
    let delay = tokio::time::sleep_until(next_candidate_deadline(
        pending.as_slice().first(),
        first_is_ipv6,
        started,
        alternate_family_delay,
    ));
    tokio::pin!(delay);

    loop {
        tokio::select! {
            result = attempts.next(), if !attempts.is_empty() => {
                let Some((address, result)) = result else {
                    continue;
                };
                match result {
                    Ok(value) => return Ok(value),
                    Err(error) => {
                        tracing::debug!(%address, %error, "TCP candidate failed");
                        if attempts.is_empty() {
                            if let Some(next) = pending.next() {
                                attempts.push(connect(next));
                                reset_candidate_delay(
                                    delay.as_mut(),
                                    pending.as_slice().first(),
                                    first_is_ipv6,
                                    started,
                                    alternate_family_delay,
                                );
                            } else {
                                return Err(error);
                            }
                        }
                    }
                }
            }
            _ = &mut delay, if !pending.as_slice().is_empty() => {
                if let Some(next) = pending.next() {
                    attempts.push(connect(next));
                    reset_candidate_delay(
                        delay.as_mut(),
                        pending.as_slice().first(),
                        first_is_ipv6,
                        started,
                        alternate_family_delay,
                    );
                }
            }
        }
    }
}

fn reset_candidate_delay(
    mut delay: std::pin::Pin<&mut tokio::time::Sleep>,
    next: Option<&SocketAddr>,
    first_is_ipv6: bool,
    started: tokio::time::Instant,
    alternate_family_delay: Option<Duration>,
) {
    delay.as_mut().reset(next_candidate_deadline(
        next,
        first_is_ipv6,
        started,
        alternate_family_delay,
    ));
}

fn next_candidate_deadline(
    next: Option<&SocketAddr>,
    first_is_ipv6: bool,
    started: tokio::time::Instant,
    alternate_family_delay: Option<Duration>,
) -> tokio::time::Instant {
    alternate_family_delay
        .filter(|_| next.is_some_and(|next| next.is_ipv6() != first_is_ipv6))
        .map(|wait| started + wait)
        .unwrap_or_else(|| tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY)
}

fn interleave_address_families(
    candidates: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    interleave_families_limited(
        candidates,
        SocketAddr::is_ipv6,
        MAX_TCP_DIAL_CANDIDATES,
        MAX_TCP_DIAL_CANDIDATES,
    )
}

fn order_dial_candidates(
    candidates: impl IntoIterator<Item = SocketAddr>,
    ip_version: IpVersion,
) -> Vec<SocketAddr> {
    let candidates = candidates.into_iter().collect::<Vec<_>>();
    let Some(prefer_ipv6) = ip_version.preferred_ipv6() else {
        return interleave_address_families(candidates);
    };
    let mut preferred = Vec::new();
    let mut alternate = Vec::new();
    let mut seen = HashSet::new();
    for candidate in candidates {
        if !seen.insert(candidate) {
            continue;
        }
        if candidate.is_ipv6() == prefer_ipv6 {
            if preferred.len() < MAX_TCP_DIAL_CANDIDATES {
                preferred.push(candidate);
            }
        } else if alternate.len() < MAX_TCP_DIAL_CANDIDATES {
            alternate.push(candidate);
        }
    }
    preferred
        .into_iter()
        .chain(alternate)
        .take(MAX_TCP_DIAL_CANDIDATES)
        .collect()
}

fn interleave_families_limited<T, F>(
    values: impl IntoIterator<Item = T>,
    is_ipv6: F,
    family_limit: usize,
    total_limit: usize,
) -> Vec<T>
where
    T: Copy + Eq + Hash,
    F: Fn(&T) -> bool,
{
    if family_limit == 0 || total_limit == 0 {
        return Vec::new();
    }

    // Keep at most `family_limit` entries from either family while scanning.
    // This preserves the resolver's first-family preference and intra-family
    // order without letting a long run of one family hide the other behind the
    // final total cap.
    let mut seen = HashSet::with_capacity(family_limit.saturating_mul(2));
    let mut ipv4 = VecDeque::new();
    let mut ipv6 = VecDeque::new();
    let mut first_is_ipv6 = None;
    for value in values {
        let queue = if is_ipv6(&value) {
            &mut ipv6
        } else {
            &mut ipv4
        };
        if queue.len() >= family_limit || !seen.insert(value) {
            continue;
        }
        first_is_ipv6.get_or_insert_with(|| is_ipv6(&value));
        queue.push_back(value);
        if ipv4.len() == family_limit && ipv6.len() == family_limit {
            break;
        }
    }

    let mut use_ipv6 = first_is_ipv6.unwrap_or(false);
    let mut ordered = Vec::with_capacity(total_limit.min(ipv4.len() + ipv6.len()));
    while ordered.len() < total_limit && (!ipv4.is_empty() || !ipv6.is_empty()) {
        let candidate = if use_ipv6 {
            ipv6.pop_front().or_else(|| ipv4.pop_front())
        } else {
            ipv4.pop_front().or_else(|| ipv6.pop_front())
        };
        if let Some(candidate) = candidate {
            ordered.push(candidate);
        }
        use_ipv6 = !use_ipv6;
    }
    ordered
}

pub(crate) async fn resolve_addresses(
    host: &str,
    port: u16,
    opts: DialOptions,
) -> Result<Vec<SocketAddr>> {
    // Literal IPs: respect address family as written.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !opts.ip_version.allows(ip, opts.ipv6) {
            bail!(
                "address {host} blocked by ip-version={:?} (ipv6={})",
                opts.ip_version,
                opts.ipv6
            );
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut candidates = Vec::new();
    if opts.read_etc_hosts {
        candidates = order_dial_candidates(
            lookup_etc_hosts(host)
                .await
                .into_iter()
                .filter(|ip| opts.ip_version.allows(*ip, opts.ipv6))
                .map(|ip| SocketAddr::new(ip, port)),
            opts.ip_version,
        );
    }
    if candidates.is_empty() {
        if let Some(binding) = opts.interface.filter(InterfaceBinding::dns_follow) {
            candidates = order_dial_candidates(
                crate::runtime::dns::resolve_system_on_interface(
                    host,
                    opts.ipv6_enabled(),
                    binding,
                )
                .await?
                .into_iter()
                .filter(|address| opts.ip_version.allows(*address, opts.ipv6))
                .map(|address| SocketAddr::new(address, port)),
                opts.ip_version,
            );
        } else {
            let addrs = lookup_host((host, port))
                .await
                .with_context(|| format!("resolve {host}:{port}"))?;
            candidates = order_dial_candidates(
                addrs.filter(|address| opts.ip_version.allows(address.ip(), opts.ipv6)),
                opts.ip_version,
            );
        }
    }
    if candidates.is_empty() {
        bail!("no usable addresses for {host}:{port} (ipv6={})", opts.ipv6);
    }
    Ok(candidates)
}

/// Best-effort lookup in the cached system hosts file.
async fn lookup_etc_hosts(host: &str) -> Vec<std::net::IpAddr> {
    crate::runtime::etc_hosts::lookup(host).await
}

#[derive(Debug, Clone)]
pub enum Outbound {
    Direct,
    Reject(crate::runtime::reject::RejectPolicy),
    Http {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        /// When true, connect to the proxy with TLS (Surge `https` type).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        /// Validate the server certificate against this name instead of the SNI
        /// (Surge `server-cert-verify-name`).
        server_cert_verify_name: Option<String>,
        always_use_connect: bool,
        headers: Option<String>,
    },
    Socks5 {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        /// SOCKS5 over TLS (Surge `socks5-tls`).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// Surge requires an explicit `udp-relay=true` opt-in.
        udp_relay: bool,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: SsMethod,
        password: String,
        obfs: Option<String>,
        obfs_host: Option<String>,
        obfs_uri: Option<String>,
        /// SIP003 plugin executable and its opaque option string.
        plugin: Option<String>,
        plugin_opts: Option<String>,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        /// Surge requires an explicit `udp-relay=true` opt-in.
        udp_relay: bool,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
    },
    Snell {
        server: String,
        port: u16,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        psk: String,
        /// Version 1 through 5.
        version: u8,
        reuse: bool,
        /// simple-obfs: `http` | `tls`
        obfs: Option<String>,
        obfs_host: Option<String>,
        obfs_uri: Option<String>,
    },
    SnellV6 {
        server: String,
        port: u16,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        psk: String,
        user_key: String,
        mode: snell::v6::Mode,
        reuse: bool,
    },
    AnyTls {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        reuse: bool,
    },
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// Inclusive port range for hopping.
        port_hopping: Option<PortHoppingConfig>,
        salamander: Option<String>,
        gecko: Option<String>,
        download_bandwidth: Option<String>,
        upload_bandwidth: Option<String>,
    },
    H2Connect {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        headers: Option<String>,
        max_streams: usize,
        /// Enable RFC 9298 CONNECT-UDP over the HTTP/2 session.
        udp_relay: bool,
        trust_tunnel: bool,
        /// Use HTTP/3 instead of the default HTTP/2 TrustTunnel transport.
        h3: bool,
    },
    Masque {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        port_hopping: Option<PortHoppingConfig>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        security: VmessSecurity,
        /// Wrap with TLS when true (sni present or explicit).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// AEAD (true) or legacy alterId (false) handshake (`vmess-aead`).
        aead: bool,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
    },
    Tuic {
        server: String,
        port: u16,
        token: Option<String>,
        uuid: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<trojan::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        port_hopping: Option<PortHoppingConfig>,
    },
    Ssh(ssh::SshConfig),
    WireGuard(Arc<wireguard::WireGuardConfig>),
    Tailscale(Arc<tailscale::TailscaleConfig>),
    External(Arc<external::ExternalConfig>),
}

impl Outbound {
    /// Stable protocol label used by diagnostics and control-plane schemas.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject(_) => "reject",
            Self::Http { tls: false, .. } => "http",
            Self::Http { tls: true, .. } => "https",
            Self::Socks5 { tls: false, .. } => "socks5",
            Self::Socks5 { tls: true, .. } => "socks5-tls",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Trojan { .. } => "trojan",
            Self::Snell { .. } => "snell",
            Self::SnellV6 { .. } => "snell",
            Self::AnyTls { .. } => "anytls",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
            Self::Vmess { .. } => "vmess",
            Self::H2Connect {
                trust_tunnel: true, ..
            } => "trust-tunnel",
            Self::H2Connect { .. } => "h2-connect",
            Self::Masque { .. } => "masque",
            Self::Ssh(_) => "ssh",
            Self::WireGuard(_) => "wireguard",
            Self::Tailscale(_) => "tailscale",
            Self::External(_) => "external",
        }
    }

    /// Remote proxy endpoint for byte-stream `underlying-proxy` chaining.
    /// QUIC outbounds use their server fields through the datagram path instead.
    pub fn proxy_endpoint(&self) -> Option<(&str, u16)> {
        match self {
            Outbound::Http { server, port, .. }
            | Outbound::Socks5 { server, port, .. }
            | Outbound::Shadowsocks { server, port, .. }
            | Outbound::Trojan { server, port, .. }
            | Outbound::Snell { server, port, .. }
            | Outbound::SnellV6 { server, port, .. }
            | Outbound::AnyTls { server, port, .. }
            | Outbound::Vmess { server, port, .. }
            | Outbound::H2Connect {
                server,
                port,
                h3: false,
                ..
            } => Some((server.as_str(), *port)),
            Outbound::Ssh(config) => Some((config.server.as_str(), config.port)),
            Outbound::WireGuard(_) | Outbound::Tailscale(_) | Outbound::External(_) => None,
            Outbound::H2Connect { h3: true, .. }
            | Outbound::Masque { .. }
            | Outbound::Hysteria2 { .. }
            | Outbound::Tuic { .. }
            | Outbound::Direct
            | Outbound::Reject(_) => None,
        }
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, Outbound::Reject(_))
    }

    /// Whether forwarding QUIC datagrams is a native capability of this leaf.
    /// `block-quic=auto` uses this instead of treating every proxy as
    /// unsuitable, which would also disable QUIC-native policies themselves.
    pub(crate) fn quic_forwarding_suitable(&self) -> bool {
        matches!(
            self,
            Self::Direct
                | Self::Hysteria2 { .. }
                | Self::Tuic { .. }
                | Self::H2Connect {
                    udp_relay: true,
                    ..
                }
                | Self::Masque { .. }
                | Self::WireGuard(_)
                | Self::Tailscale(_)
        )
    }

    /// Whether this outbound can carry UDP when selected as a leaf.
    /// Used by control-plane UI labels (`Trojan / UDP`).
    pub fn udp_capable(&self) -> bool {
        match self {
            Self::Direct => true,
            Self::Reject(_) | Self::Http { .. } | Self::Ssh(_) => false,
            Self::H2Connect { udp_relay, .. } => *udp_relay,
            Self::Masque { .. } => true,
            Self::WireGuard(_) | Self::Tailscale(_) => true,
            Self::External(config) => config.udp_relay(),
            Self::Socks5 { udp_relay, .. } => *udp_relay,
            Self::Shadowsocks {
                udp_relay, plugin, ..
            } => *udp_relay && plugin.is_none(),
            Self::Snell { version, .. } => *version >= 3,
            Self::Trojan { .. }
            | Self::SnellV6 { .. }
            | Self::AnyTls { .. }
            | Self::Vmess { .. }
            | Self::Hysteria2 { .. }
            | Self::Tuic { .. } => true,
        }
    }
}

fn hysteria2_config(outbound: &Outbound) -> Hy2Config {
    let Outbound::Hysteria2 {
        server,
        port,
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
    } = outbound
    else {
        unreachable!("hysteria2 config requested for another outbound")
    };
    let download_bandwidth_bps = download_bandwidth
        .as_deref()
        .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps);
    Hy2Config {
        server: server.clone(),
        port: *port,
        password: password.clone(),
        sni: sni.clone(),
        skip_cert_verify: *skip_cert_verify,
        server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
        alpn: alpn.clone(),
        client_identity: client_identity.clone(),
        server_cert_verify_name: server_cert_verify_name.clone(),
        port_hopping: port_hopping.clone(),
        salamander: salamander.clone(),
        gecko: gecko.clone(),
        download_bandwidth_bps,
        upload_bandwidth_bps: upload_bandwidth
            .as_deref()
            .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps)
            .or(download_bandwidth_bps),
    }
}

fn tuic_config(outbound: &Outbound) -> TuicConfig {
    let Outbound::Tuic {
        server,
        port,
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
    } = outbound
    else {
        unreachable!("TUIC config requested for another outbound")
    };
    TuicConfig {
        server: server.clone(),
        port: *port,
        token: token.clone(),
        uuid: uuid.clone(),
        password: password.clone(),
        sni: sni.clone(),
        skip_cert_verify: *skip_cert_verify,
        server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
        alpn: alpn.clone(),
        client_identity: client_identity.clone(),
        server_cert_verify_name: server_cert_verify_name.clone(),
        port_hopping: port_hopping.clone(),
    }
}

/// Connect to `target_host:target_port`, optionally using a pre-connected
/// transport to the **proxy server** for `underlying-proxy` chaining.
pub async fn dial_with_transport(
    outbound: &Outbound,
    transport: Option<AnyStream>,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
    resolved: ResolvedAddresses,
    reuse_scope: &str,
) -> Result<AnyStream> {
    match outbound {
        Outbound::Reject(policy) => Err(crate::runtime::reject::RejectError::new(*policy).into()),
        Outbound::Direct => {
            if let Some(t) = transport {
                // underlying on DIRECT is unusual; treat transport as already the target.
                return Ok(t);
            }
            let s = tcp_connect_with_addresses(target_host, target_port, opts, resolved)
                .await
                .with_context(|| format!("DIRECT connect {target_host}:{target_port}"))?;
            Ok(AnyStream::new(s))
        }
        value @ Outbound::Http {
            username,
            password,
            headers,
            ..
        } => {
            let mut stream = dial_http_forward(value, transport, opts).await?;
            http_connect_handshake(
                &mut stream,
                target_host,
                target_port,
                username.as_deref(),
                password.as_deref(),
                headers.as_deref(),
            )
            .await?;
            Ok(stream)
        }
        Outbound::Socks5 {
            server,
            port,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            ..
        } => {
            let mut stream = match transport {
                Some(stream) => stream,
                None => AnyStream::new(
                    tcp_connect(server, *port, opts)
                        .await
                        .with_context(|| format!("SOCKS5 connect {server}:{port}"))?,
                ),
            };
            if *tls {
                stream = trojan::wrap_tls_stream_proxy_configured_with_identity(
                    stream,
                    server,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                )
                .await
                .with_context(|| format!("TLS to socks5-tls {server}"))?;
            }
            socks5_handshake(&mut stream, username.as_deref(), password.as_deref()).await?;
            socks5_connect(&mut stream, target_host, target_port).await?;
            Ok(stream)
        }
        Outbound::Ssh(config) => {
            let stream = match transport {
                Some(stream) => stream,
                None => AnyStream::new(
                    tcp_connect(&config.server, config.port, opts)
                        .await
                        .with_context(|| {
                            format!("SSH connect {}:{}", config.server, config.port)
                        })?,
                ),
            };
            ssh::dial_ssh_over(stream, config, target_host, target_port, opts.timeout).await
        }
        Outbound::WireGuard(_) => {
            bail!("WireGuard requires a policy-engine scoped userspace network session")
        }
        Outbound::Tailscale(_) => {
            bail!("Tailscale requires a policy-engine scoped userspace network session")
        }
        Outbound::External(_) => {
            bail!("external requires a policy-engine scoped process lifecycle")
        }
        Outbound::Shadowsocks {
            server,
            port,
            method,
            password,
            obfs,
            obfs_host,
            obfs_uri,
            plugin,
            plugin_opts,
            ..
        } => {
            if let Some(executable) = plugin.as_deref() {
                let stream = sip003::connect(
                    executable,
                    plugin_opts.as_deref(),
                    server,
                    *port,
                    transport,
                    opts.timeout,
                    reuse_scope,
                )
                .await?;
                return ss::dial_ss_over(stream, *method, password, target_host, target_port).await;
            }
            if let Some(t) = transport {
                let host = obfs_host.as_deref().unwrap_or(server);
                let t = crate::runtime::outbound::simple_obfs::wrap_obfs(
                    t,
                    obfs.as_deref(),
                    host,
                    *port,
                    obfs_uri.as_deref(),
                )
                .await?;
                ss::dial_ss_over(t, *method, password, target_host, target_port).await
            } else {
                ss::dial_ss(
                    server,
                    *port,
                    *method,
                    password,
                    obfs.as_deref(),
                    obfs_host.as_deref(),
                    obfs_uri.as_deref(),
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        Outbound::Trojan {
            server,
            port,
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
            if let Some(t) = transport {
                let (server_name, _) = trojan::resolve_sni(server, sni.as_deref());
                let mut stream = trojan::wrap_tls_stream_proxy_configured_with_identity(
                    t,
                    server,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                )
                .await
                .context("trojan TLS over underlying-proxy")?;
                if *ws {
                    let path = ws_path.as_deref().unwrap_or("/");
                    let headers =
                        crate::runtime::outbound::ws::parse_ws_headers(ws_headers.as_deref());
                    stream = crate::runtime::outbound::ws::upgrade_websocket(
                        stream,
                        server_name,
                        *port,
                        path,
                        &headers,
                    )
                    .await?;
                }
                trojan::dial_trojan_over(stream, password, target_host, target_port).await
            } else {
                trojan::dial_trojan(
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                    *ws,
                    ws_path.as_deref(),
                    ws_headers.as_deref(),
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        Outbound::Snell {
            server,
            port,
            psk,
            version,
            reuse,
            obfs,
            obfs_host,
            obfs_uri,
            ..
        } => {
            if let Some(t) = transport {
                let host = obfs_host.as_deref().unwrap_or(server);
                let t = crate::runtime::outbound::simple_obfs::wrap_obfs(
                    t,
                    obfs.as_deref(),
                    host,
                    *port,
                    obfs_uri.as_deref(),
                )
                .await?;
                snell::dial_snell_over(t, psk, *version, *reuse, target_host, target_port).await
            } else {
                snell::dial_snell(
                    server,
                    *port,
                    psk,
                    *version,
                    *reuse,
                    obfs.as_deref(),
                    obfs_host.as_deref(),
                    obfs_uri.as_deref(),
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        Outbound::SnellV6 {
            server,
            port,
            psk,
            user_key,
            mode,
            reuse,
            ..
        } => {
            let client = snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                *mode,
            );
            if *reuse {
                return snell::v6::reuse::dial_reused_with_physical_identity(
                    client,
                    reuse_scope,
                    server,
                    *port,
                    opts.physical_identity(),
                    target_host,
                    target_port,
                    opts.timeout,
                    |_| None,
                    || async {
                        match transport {
                            Some(t) => Ok(AnyStream::new(t)),
                            None => crate::runtime::outbound::tcp_connect(server, *port, opts)
                                .await
                                .map(AnyStream::new)
                                .with_context(|| format!("snell v6 connect {server}:{port}")),
                        }
                    },
                )
                .await
                .with_context(|| format!("snell v6 reuse dial {server}:{port}"));
            }
            let stream = match transport {
                Some(t) => AnyStream::new(t),
                None => crate::runtime::outbound::tcp_connect(server, *port, opts)
                    .await
                    .map(AnyStream::new)
                    .with_context(|| format!("snell v6 connect {server}:{port}"))?,
            };
            let conn = client
                .dial_tcp(stream, target_host, target_port)
                .await
                .with_context(|| format!("snell v6 dial {server}:{port}"))?;
            Ok(AnyStream::new(conn))
        }
        Outbound::AnyTls {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            reuse,
        } => {
            if let Some(t) = transport {
                let t = trojan::wrap_tls_stream_proxy_configured_with_identity(
                    t,
                    server,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                )
                .await
                .context("anytls TLS over underlying-proxy")?;
                anytls::dial_anytls_over(t, password, target_host, target_port, opts.timeout).await
            } else {
                anytls::dial_anytls(
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                    reuse_scope,
                    *reuse,
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        value @ Outbound::Hysteria2 { .. } => {
            if transport.is_some() {
                bail!("hysteria2 cannot use underlying-proxy (requires QUIC/UDP)");
            }
            let cfg = hysteria2_config(value);
            hysteria2::dial_hysteria2(&cfg, target_host, target_port, opts, reuse_scope).await
        }
        Outbound::H2Connect {
            server,
            port,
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
            udp_relay: _,
            trust_tunnel,
            h3,
        } => {
            if *h3 {
                if transport.is_some() {
                    bail!("trust-tunnel h3 requires a UDP-capable underlying-proxy");
                }
                let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                    server: server.clone(),
                    port: *port,
                    username: username.clone(),
                    password: password.clone(),
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                    client_identity: client_identity.clone(),
                    server_cert_verify_name: server_cert_verify_name.clone(),
                    headers: headers.clone(),
                    max_streams: *max_streams,
                    alpn: alpn.clone(),
                    port_hopping: None,
                };
                let request = crate::runtime::outbound::h3_connect::tcp_connect_request(
                    target_host,
                    target_port,
                    Some("spike trust-tunnel"),
                )?;
                return crate::runtime::outbound::h3_connect::open_stream(
                    &config,
                    reuse_scope,
                    request,
                    opts,
                )
                .await;
            }
            let cfg = crate::runtime::outbound::h2_connect::H2ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                alpn: alpn.clone(),
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: headers.clone(),
                max_streams: *max_streams,
                trust_tunnel: *trust_tunnel,
            };
            if let Some(stream) = transport {
                crate::runtime::outbound::h2_connect::dial_h2_connect_over(
                    &cfg,
                    stream,
                    target_host,
                    target_port,
                )
                .await
            } else {
                crate::runtime::outbound::h2_connect::dial_h2_connect(
                    &cfg,
                    target_host,
                    target_port,
                    reuse_scope,
                    opts,
                )
                .await
            }
        }
        Outbound::Masque {
            server,
            port,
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
            if transport.is_some() {
                bail!("MASQUE requires a UDP-capable underlying-proxy");
            }
            let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: None,
                max_streams: 0,
                alpn: alpn.clone(),
                port_hopping: port_hopping.clone(),
            };
            let request = crate::runtime::outbound::h3_connect::tcp_connect_request(
                target_host,
                target_port,
                None,
            )?;
            crate::runtime::outbound::h3_connect::open_stream(&config, reuse_scope, request, opts)
                .await
        }
        Outbound::Vmess {
            server,
            port,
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
            if let Some(mut t) = transport {
                if *tls {
                    t = trojan::wrap_tls_stream_proxy_configured_with_identity(
                        t,
                        server,
                        sni.as_deref(),
                        *skip_cert_verify,
                        *server_cert_fingerprint_sha256,
                        alpn,
                        server_cert_verify_name.as_deref(),
                        client_identity.as_deref(),
                    )
                    .await
                    .context("vmess TLS over underlying-proxy")?;
                }
                if *ws {
                    let path = ws_path.as_deref().unwrap_or("/");
                    let headers =
                        crate::runtime::outbound::ws::parse_ws_headers(ws_headers.as_deref());
                    let (websocket_host, _) = trojan::resolve_sni(server, sni.as_deref());
                    t = crate::runtime::outbound::ws::upgrade_websocket(
                        t,
                        websocket_host,
                        *port,
                        path,
                        &headers,
                    )
                    .await?;
                }
                vmess::dial_vmess_over(t, uuid, *security, target_host, target_port, !*aead).await
            } else {
                vmess::dial_vmess(
                    server,
                    *port,
                    uuid,
                    *security,
                    *tls,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                    !*aead,
                    *ws,
                    ws_path.as_deref(),
                    ws_headers.as_deref(),
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        value @ Outbound::Tuic { .. } => {
            if transport.is_some() {
                bail!("tuic cannot use underlying-proxy (requires QUIC/UDP)");
            }
            let cfg = tuic_config(value);
            tuic::dial_tuic(&cfg, target_host, target_port, opts, reuse_scope).await
        }
    }
}

/// Connect to an HTTP/HTTPS proxy without issuing CONNECT. The caller writes
/// one or more absolute-form HTTP requests to the returned stream.
pub(crate) async fn dial_http_forward(
    outbound: &Outbound,
    transport: Option<AnyStream>,
    opts: DialOptions,
) -> Result<AnyStream> {
    let Outbound::Http {
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        client_identity,
        server_cert_verify_name,
        ..
    } = outbound
    else {
        bail!("absolute-form forwarding requires an HTTP proxy outbound")
    };
    let mut stream = match transport {
        Some(stream) => stream,
        None => AnyStream::new(
            tcp_connect(server, *port, opts)
                .await
                .with_context(|| format!("HTTP(S) proxy connect {server}:{port}"))?,
        ),
    };
    if *tls {
        stream = trojan::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            server,
            sni.as_deref(),
            *skip_cert_verify,
            *server_cert_fingerprint_sha256,
            alpn,
            server_cert_verify_name.as_deref(),
            client_identity.as_deref(),
        )
        .await
        .with_context(|| format!("TLS to https proxy {server}"))?;
    }
    Ok(stream)
}

/// Connect through a QUIC outbound whose UDP socket is supplied by another
/// recursively resolved policy.
pub(crate) async fn dial_with_datagram(
    outbound: &Outbound,
    datagram: PolicyDatagram,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
    reuse_scope: &str,
) -> Result<AnyStream> {
    match outbound {
        value @ Outbound::Hysteria2 { .. } => {
            hysteria2::dial_hysteria2_over_policy(
                &hysteria2_config(value),
                target_host,
                target_port,
                opts,
                reuse_scope,
                datagram,
            )
            .await
        }
        value @ Outbound::Tuic { .. } => {
            tuic::dial_tuic_over_policy(
                &tuic_config(value),
                target_host,
                target_port,
                opts,
                reuse_scope,
                datagram,
            )
            .await
        }
        Outbound::H2Connect {
            server,
            port,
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
            h3: true,
            ..
        } => {
            let config = h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: headers.clone(),
                max_streams: *max_streams,
                alpn: alpn.clone(),
                port_hopping: None,
            };
            let request = h3_connect::tcp_connect_request(
                target_host,
                target_port,
                trust_tunnel.then_some("spike trust-tunnel"),
            )?;
            h3_connect::open_stream_over_policy(&config, reuse_scope, request, opts, datagram).await
        }
        Outbound::Masque {
            server,
            port,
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
            if port_hopping.is_some() {
                bail!("MASQUE port-hopping cannot be combined with underlying-proxy");
            }
            let config = h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: None,
                max_streams: 0,
                alpn: alpn.clone(),
                port_hopping: None,
            };
            let request = h3_connect::tcp_connect_request(target_host, target_port, None)?;
            h3_connect::open_stream_over_policy(&config, reuse_scope, request, opts, datagram).await
        }
        _ => bail!(
            "datagram underlying transport requires Hysteria2, TUIC, TrustTunnel h3, or MASQUE"
        ),
    }
}

async fn http_connect_handshake<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    configured_headers: Option<&str>,
) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let authority = proxy_authority(target_host, target_port);
    let configured_headers = proxy_headers::parse_and_expand(configured_headers)?;
    let replaces_host = configured_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("host"));
    let replaces_auth = configured_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("proxy-authorization"));
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\n");
    if !replaces_host {
        req.push_str(&format!("Host: {authority}\r\n"));
    }
    if !replaces_auth && let (Some(u), Some(p)) = (username, password) {
        let token = base64_encode(&format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in configured_headers {
        req.push_str(&header.name);
        req.push_str(": ");
        req.push_str(&header.value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut buf = [0u8; 8192];
    let mut n = 0usize;
    loop {
        let read = stream.read(&mut buf[n..]).await?;
        if read == 0 {
            bail!("HTTP proxy closed during CONNECT");
        }
        n += read;
        if let Some(pos) = find_double_crlf(&buf[..n]) {
            let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
            let status = head.lines().next().unwrap_or("");
            if !status.contains(" 200") {
                bail!("HTTP proxy CONNECT failed: {status}");
            }
            break;
        }
        if n == buf.len() {
            bail!("HTTP proxy CONNECT response too large");
        }
    }
    Ok(())
}

fn proxy_authority(host: &str, port: u16) -> String {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

pub(crate) async fn socks5_handshake<S>(
    stream: &mut S,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if username.is_some() {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("invalid SOCKS version from server");
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let u = username.unwrap_or("");
            let p = password.unwrap_or("");
            if u.len() > 255 || p.len() > 255 {
                bail!("SOCKS5 credentials too long");
            }
            let mut req = Vec::with_capacity(3 + u.len() + p.len());
            req.push(0x01);
            req.push(u.len() as u8);
            req.extend_from_slice(u.as_bytes());
            req.push(p.len() as u8);
            req.extend_from_slice(p.as_bytes());
            stream.write_all(&req).await?;
            let mut auth = [0u8; 2];
            stream.read_exact(&mut auth).await?;
            if auth[1] != 0x00 {
                bail!("SOCKS5 auth failed");
            }
            Ok(())
        }
        0xFF => bail!("SOCKS5 no acceptable auth"),
        o => bail!("SOCKS5 unexpected auth method {o}"),
    }
}

pub(crate) async fn socks5_connect<S>(stream: &mut S, host: &str, port: u16) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("hostname too long for SOCKS5");
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("bad SOCKS5 connect response");
    }
    if hdr[1] != 0x00 {
        bail!("SOCKS5 connect failed with code {}", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        _ => bail!("unknown SOCKS5 atyp"),
    }
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Public for probe absolute-form Proxy-Authorization.
pub fn base64_encode_basic(input: &str) -> String {
    base64_encode(input)
}

fn base64_encode(input: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((triple >> 18) & 63) as usize] as char);
        out.push(T[((triple >> 12) & 63) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(T[((triple >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(T[(triple & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn missing_interface_falls_back_only_when_allowed() {
        let missing = "spike-missing-interface";
        let strict = InterfaceBinding::new(missing, false, false).unwrap();
        let error = bind_udp_socket_std(false, DialOptions::default().with_interface(Some(strict)))
            .unwrap_err();
        assert!(error.to_string().contains(missing));

        let fallback = InterfaceBinding::new(missing, true, false).unwrap();
        bind_udp_socket_std(false, DialOptions::default().with_interface(Some(fallback))).unwrap();
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "cygwin",
        target_os = "illumos"
    ))]
    #[test]
    fn udp_socket_applies_tos() {
        let socket = bind_udp_socket_std(
            false,
            DialOptions::default().with_socket_settings(false, Some(0xb8)),
        )
        .unwrap();
        assert_eq!(socket2::SockRef::from(&socket).tos_v4().unwrap(), 0xb8);
    }

    #[test]
    fn ip_version_filters_and_orders_candidates() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let candidates = [v4, v6];

        assert_eq!(
            order_dial_candidates(
                candidates
                    .into_iter()
                    .filter(|address| IpVersion::PreferV6.allows(address.ip(), false)),
                IpVersion::PreferV6,
            ),
            vec![v6, v4]
        );
        assert_eq!(
            order_dial_candidates(
                candidates
                    .into_iter()
                    .filter(|address| IpVersion::V4Only.allows(address.ip(), true)),
                IpVersion::V4Only,
            ),
            vec![v4]
        );
        assert_eq!(
            order_dial_candidates(
                candidates
                    .into_iter()
                    .filter(|address| IpVersion::V6Only.allows(address.ip(), false)),
                IpVersion::V6Only,
            ),
            vec![v6]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_blocking_connect_retry_is_limited_to_local_routes() {
        let unreachable = std::io::Error::from_raw_os_error(libc::EHOSTUNREACH);
        let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);

        assert!(should_retry_macos_blocking_connect(
            "10.0.0.1:443".parse().unwrap(),
            &unreachable
        ));
        assert!(should_retry_macos_blocking_connect(
            "[fd00::1]:443".parse().unwrap(),
            &unreachable
        ));
        assert!(!should_retry_macos_blocking_connect(
            "203.0.113.1:443".parse().unwrap(),
            &unreachable
        ));
        assert!(!should_retry_macos_blocking_connect(
            "10.0.0.1:443".parse().unwrap(),
            &refused
        ));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_blocking_connect_fallback_preserves_tokio_stream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let stream = connect_tcp_candidate_blocking(
            address,
            DialOptions {
                timeout: Duration::from_secs(1),
                ..DialOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), address);
        accept.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tcp_socket_applies_tfo_and_tos() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        let opts = DialOptions::default().with_tcp_settings(true, Some(0xb8));
        apply_tcp_socket_settings(&socket, false, opts).unwrap();
        assert_eq!(socket.tos_v4().unwrap(), 0xb8);

        use std::os::fd::AsRawFd;
        let mut enabled: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
        // SAFETY: the socket descriptor and output pointers remain valid for
        // the call and `length` describes the exact destination buffer.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN_CONNECT,
                (&mut enabled as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(enabled, 1);
    }

    struct AttemptDrop(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for AttemptDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn resolved_addresses_do_not_fall_back_to_system_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let opts = DialOptions {
            ipv6: true,
            timeout: Duration::from_secs(1),
            ..DialOptions::default()
        };

        // `localhost` would reach the listener through the system resolver.
        // The supplied IPv6 address intentionally has no listener; falling
        // back to the IPv4 localhost mapping would therefore turn this
        // expected error into a successful connection to another address.
        tcp_connect_with_addresses(
            "localhost",
            port,
            opts,
            ResolvedAddresses::resolved(["::1".parse().unwrap()]),
        )
        .await
        .unwrap_err();
    }

    #[tokio::test]
    async fn selected_ipv6_endpoint_bypasses_only_the_global_family_gate() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let selected = "::1".parse().unwrap();

        let stream = tcp_connect_with_addresses(
            "::1",
            port,
            DialOptions::default(),
            ResolvedAddresses::selected_endpoint(selected),
        )
        .await
        .unwrap();
        assert!(stream.peer_addr().unwrap().ip().is_ipv6());
        accept.await.unwrap();

        let error = tcp_connect_with_addresses(
            "::1",
            port,
            DialOptions::default().with_ip_version(IpVersion::V4Only),
            ResolvedAddresses::selected_endpoint(selected),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn empty_resolved_result_does_not_fall_back_to_system_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let error = tcp_connect_with_addresses(
            "localhost",
            port,
            DialOptions::default(),
            ResolvedAddresses::resolved([]),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn deferred_configured_resolution_fails_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let error = tcp_connect_with_addresses(
            "unresolved.example.test",
            port,
            DialOptions::default(),
            ResolvedAddresses::deferred(resolver),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn all_configured_resolution_candidates_are_usable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let stream = tcp_connect_with_addresses(
            "does-not-resolve.invalid",
            port,
            DialOptions {
                ipv6: true,
                ..DialOptions::default()
            },
            ResolvedAddresses::resolved(["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()]),
        )
        .await
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap().ip().to_string(), "127.0.0.1");
        accept.await.unwrap();
    }

    #[test]
    fn candidates_preserve_resolver_preference_and_alternate_families() {
        let addresses = interleave_address_families(vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]);

        assert_eq!(
            addresses,
            vec![
                "[2001:db8::1]:443".parse().unwrap(),
                "192.0.2.1:443".parse().unwrap(),
                "[2001:db8::2]:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn resolved_candidates_retain_one_dial_budget_per_family() {
        let addresses = (1..=40)
            .map(|suffix| {
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, suffix,
                ))
            })
            .chain(
                (1..=40)
                    .map(|suffix| std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, suffix))),
            );
        let resolved = ResolvedAddresses::resolved(addresses);
        let candidates = resolved.addresses().unwrap();

        assert_eq!(candidates.len(), MAX_RESOLVED_ADDRESSES);
        assert!(
            candidates
                .as_chunks::<2>()
                .0
                .iter()
                .all(|pair| pair[0].is_ipv6() && pair[1].is_ipv4())
        );
        assert_eq!(
            candidates[0],
            "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            candidates[1],
            "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
        );

        let ipv4_candidates = interleave_address_families(
            candidates
                .iter()
                .copied()
                .filter(std::net::IpAddr::is_ipv4)
                .map(|ip| SocketAddr::new(ip, 443)),
        );
        assert_eq!(ipv4_candidates.len(), MAX_TCP_DIAL_CANDIDATES);
    }

    #[tokio::test]
    async fn candidate_race_never_starts_more_than_the_limit() {
        let candidates = (1..=64)
            .map(|suffix| SocketAddr::new(std::net::Ipv4Addr::new(192, 0, 2, suffix).into(), 443))
            .collect();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempt_count = Arc::clone(&attempts);

        let error = race_candidates(candidates, None, move |address| {
            attempt_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                (
                    address,
                    Err::<SocketAddr, _>(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "simulated refusal",
                    )),
                )
            }
        })
        .await
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            MAX_TCP_DIAL_CANDIDATES
        );
    }

    #[tokio::test]
    async fn stalled_first_family_does_not_block_the_other_family() {
        let slow = "[2001:db8::1]:443".parse().unwrap();
        let fast = "192.0.2.1:443".parse().unwrap();
        let started = std::time::Instant::now();
        let slow_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempt_drops = Arc::clone(&slow_drops);

        let winner = tokio::time::timeout(
            Duration::from_secs(1),
            race_candidates(vec![slow, fast], None, move |address| {
                let attempt_drops = Arc::clone(&attempt_drops);
                async move {
                    let _drop = (address == slow).then(|| AttemptDrop(attempt_drops));
                    if address == slow {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        (
                            address,
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "simulated stalled address",
                            )),
                        )
                    } else {
                        (address, Ok(address))
                    }
                }
            }),
        )
        .await
        .expect("alternate family should start before the first attempt times out")
        .unwrap();

        assert_eq!(winner, fast);
        assert!(started.elapsed() >= HAPPY_EYEBALLS_DELAY);
        assert_eq!(
            slow_drops.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "returning the winner must drop the stalled connection future"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn preferred_family_waits_three_seconds_before_alternate() {
        let preferred = "192.0.2.1:443".parse().unwrap();
        let alternate = "[2001:db8::1]:443".parse().unwrap();
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&attempts);
        let dial = tokio::spawn(async move {
            race_candidates(
                vec![preferred, alternate],
                Some(PREFERRED_FAMILY_FALLBACK_DELAY),
                move |address| {
                    recorded.lock().unwrap().push(address);
                    async move {
                        if address == preferred {
                            std::future::pending::<()>().await;
                        }
                        (address, Ok(address))
                    }
                },
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred]);
        tokio::time::advance(Duration::from_millis(2_999)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred]);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(dial.await.unwrap().unwrap(), alternate);
    }

    #[tokio::test]
    async fn outer_deadline_drops_pending_connection_attempts() {
        let address = "192.0.2.1:443".parse().unwrap();
        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempt_drops = Arc::clone(&drops);

        let result = tokio::time::timeout(
            Duration::from_millis(10),
            race_candidates(vec![address], None, move |address| {
                let attempt_drops = Arc::clone(&attempt_drops);
                async move {
                    let _drop = AttemptDrop(attempt_drops);
                    std::future::pending::<()>().await;
                    (address, Ok(address))
                }
            }),
        )
        .await;

        assert!(result.is_err());
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    async fn assert_chained_protocol_starts_with_tls(outbound: Outbound) {
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let dial = dial_with_transport(
            &outbound,
            Some(AnyStream::new(client)),
            "target.example",
            443,
            DialOptions::default(),
            ResolvedAddresses::Unresolved,
            "test-scope",
        );
        let inspect = async move {
            let mut record = [0u8; 3];
            server.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 0x16, "expected a TLS handshake record");
            assert_eq!(&record[1..], &[0x03, 0x01], "expected TLS record version");
            server.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(dial, inspect);
        assert!(
            result.is_err(),
            "the mock TLS peer closes after ClientHello"
        );
    }

    #[test]
    fn http_connect_authority_brackets_ipv6_literals() {
        assert_eq!(proxy_authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(proxy_authority("[2001:db8::1]", 443), "[2001:db8::1]:443");
        assert_eq!(proxy_authority("proxy.example", 443), "proxy.example:443");
    }

    #[test]
    fn parse_https_positional_auth() {
        use crate::runtime::policy::outbound_from_proxy_body;
        // Mock credentials/host only — never put real subscription nodes in tests.
        let ob = outbound_from_proxy_body(
            "https,proxy.example.test,8443,mock-user,mock-pass,tfo=true,skip-cert-verify=true",
        )
        .unwrap();
        match ob {
            Outbound::Http {
                server,
                port,
                username,
                password,
                tls,
                skip_cert_verify,
                ..
            } => {
                assert_eq!(server, "proxy.example.test");
                assert_eq!(port, 8443);
                assert_eq!(username.as_deref(), Some("mock-user"));
                assert_eq!(password.as_deref(), Some("mock-pass"));
                assert!(tls);
                assert!(skip_cert_verify);
            }
            _ => panic!("expected Http"),
        }
    }

    #[test]
    fn snell_udp_capability_starts_with_version_three() {
        use crate::runtime::policy::outbound_from_proxy_body;

        let v1 =
            outbound_from_proxy_body("snell,proxy.example.test,8388,psk=mock-secret,version=1")
                .unwrap();
        let v3 =
            outbound_from_proxy_body("snell,proxy.example.test,8388,psk=mock-secret,version=3")
                .unwrap();
        assert!(!v1.udp_capable());
        assert!(v3.udp_capable());
    }

    #[tokio::test]
    async fn tls_protocols_negotiate_tls_over_underlying_streams() {
        let protocols = [
            Outbound::Http {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                always_use_connect: false,
                headers: None,
            },
            Outbound::Socks5 {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                udp_relay: false,
            },
            Outbound::Trojan {
                server: "proxy.example".into(),
                port: 443,
                password: "test-password".into(),
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                ws: false,
                ws_path: None,
                ws_headers: None,
            },
            Outbound::AnyTls {
                server: "proxy.example".into(),
                port: 443,
                password: "test-password".into(),
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                reuse: false,
            },
            Outbound::Vmess {
                server: "proxy.example".into(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                security: VmessSecurity::Aes128Gcm,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                aead: true,
                ws: false,
                ws_path: None,
                ws_headers: None,
            },
            Outbound::H2Connect {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                headers: None,
                max_streams: 3,
                udp_relay: false,
                trust_tunnel: false,
                h3: false,
            },
        ];

        for outbound in protocols {
            assert_chained_protocol_starts_with_tls(outbound).await;
        }
    }
}
