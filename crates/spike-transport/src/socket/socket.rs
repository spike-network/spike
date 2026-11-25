//! Physical socket settings and bounded address racing. No DNS or policy lookup.

use super::tcp_retransmission;
use crate::TcpConnection;
use anyhow::{Context, Result, bail};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::CString;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::net::TcpStream;
use tokio::net::{TcpSocket, UdpSocket};

/// Maximum number of physical TCP dial candidates retained per attempt.
pub const MAX_TCP_DIAL_CANDIDATES: usize = 32;
const MAX_INTERFACE_NAME_BYTES: usize = 63;
const PREFERRED_FAMILY_FALLBACK_DELAY: Duration = Duration::from_secs(3);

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
    pub fn enables_quic(self) -> bool {
        self != Self::Off
    }

    /// Userspace layer-3 transports retain their conservative default: ECN
    /// must be requested explicitly because their embedded TCP stacks do not
    /// all negotiate or merge ECN markings yet.
    pub fn enables_layer3(self) -> bool {
        self == Self::On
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

    pub fn allows(self, address: IpAddr, global_ipv6: bool) -> bool {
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
    /// Optional policy override; true also bypasses macOS TFO heuristics.
    pub tfo_override: Option<bool>,
    /// Optional IPv4 TOS / IPv6 traffic-class byte.
    pub tos: Option<u8>,
    pub ecn: EcnMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PhysicalDialIdentity {
    ipv6: bool,
    read_etc_hosts: bool,
    interface: Option<InterfaceBinding>,
    ip_version: IpVersion,
    tfo: bool,
    tfo_override: Option<bool>,
    tos: Option<u8>,
    ecn: EcnMode,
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
            tfo_override: None,
            tos: None,
            ecn: EcnMode::Auto,
        }
    }
}

impl DialOptions {
    pub fn physical_identity(self) -> PhysicalDialIdentity {
        PhysicalDialIdentity {
            ipv6: self.ipv6,
            read_etc_hosts: self.read_etc_hosts,
            interface: self.interface,
            ip_version: self.ip_version,
            tfo: self.tfo,
            tfo_override: self.tfo_override,
            tos: self.tos,
            ecn: self.ecn,
        }
    }

    pub fn with_interface(mut self, interface: Option<InterfaceBinding>) -> Self {
        self.interface = interface;
        self
    }

    /// Options for a socket that talks to `peer`. Loopback stays on the host,
    /// and macOS rejects loopback connects from interface-bound sockets
    /// (`EADDRNOTAVAIL`), so the physical binding is dropped for them.
    pub fn for_peer(mut self, peer: IpAddr) -> Self {
        if peer.to_canonical().is_loopback() {
            self.interface = None;
        }
        self
    }

    pub fn with_ip_version(mut self, ip_version: IpVersion) -> Self {
        self.ip_version = ip_version;
        self
    }

    pub fn with_tcp_settings(self, tfo: bool, tos: Option<u8>) -> Self {
        self.with_socket_settings(tfo, tos)
    }

    pub fn with_tfo_override(mut self, value: Option<bool>) -> Self {
        self.tfo_override = value;
        self
    }

    pub fn effective_tfo(self) -> bool {
        self.tfo_override.unwrap_or(self.tfo)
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

/// Connect one of the already-resolved candidates using bounded address
/// racing. The caller owns the overall timeout, including resolution and any
/// protocol handshake that follows this physical connect.
/// Single-address TFO may defer the handshake until first I/O; initialization
/// is not a reachability probe. On macOS, multiple candidates complete TCP
/// before selection, without speculative or replayed application writes.
pub async fn connect_candidates(
    host: &str,
    port: u16,
    candidates: Vec<SocketAddr>,
    opts: DialOptions,
) -> Result<TcpConnection> {
    if candidates.is_empty() {
        bail!("no usable addresses for {host}:{port}");
    }
    #[cfg(target_os = "macos")]
    let confirm_fast_open = opts.effective_tfo() && candidates.len() > 1;
    let stream = race_candidates(
        candidates,
        opts.ip_version
            .preferred_ipv6()
            .map(|_| PREFERRED_FAMILY_FALLBACK_DELAY),
        |candidate| async move {
            let result = async {
                let stream = connect_tcp_candidate(candidate, opts).await?;
                #[cfg(target_os = "macos")]
                let stream = {
                    let mut stream = stream;
                    if confirm_fast_open {
                        // A successful send may buffer data before connection refusal.
                        // Confirm a multi-address winner without replaying application bytes.
                        stream.confirm_connected().await?;
                    }
                    stream
                };
                Ok(stream)
            }
            .await;
            (candidate, result)
        },
    )
    .await?;
    let _ = stream.set_nodelay(true);
    tcp_retransmission::record_stream(stream.get_ref());
    Ok(stream)
}

async fn connect_tcp_candidate(
    candidate: SocketAddr,
    opts: DialOptions,
) -> std::io::Result<TcpConnection> {
    let socket = configured_tcp_socket(candidate, opts)?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "macos")]
    let result = if opts.effective_tfo() {
        connect_tcp_fast_open_macos(socket, candidate)
    } else {
        TcpSocket::from_std_stream(socket.into())
            .connect(candidate)
            .await
            .map(TcpConnection::from)
    };
    #[cfg(not(target_os = "macos"))]
    let result = TcpSocket::from_std_stream(socket.into())
        .connect(candidate)
        .await
        .map(TcpConnection::from);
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

#[cfg(target_os = "macos")]
fn arm_tcp_fast_open_macos(socket: &socket2::Socket, candidate: SocketAddr) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let address = socket2::SockAddr::from(candidate);
    let endpoints = libc::sa_endpoints_t {
        sae_srcif: 0,
        sae_srcaddr: std::ptr::null(),
        sae_srcaddrlen: 0,
        sae_dstaddr: address.as_ptr().cast(),
        sae_dstaddrlen: address.len(),
    };
    // No authentication flag: the kernel must retain normal TFO cookie checks.
    // The first read/write resumes the TCP handshake and can carry first-write data.
    // SAFETY: the owned socket, sockaddr and endpoints remain live throughout the call.
    let result = unsafe {
        libc::connectx(
            socket.as_raw_fd(),
            &endpoints,
            0,
            libc::CONNECT_RESUME_ON_READ_WRITE | libc::CONNECT_DATA_IDEMPOTENT,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINPROGRESS) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

#[cfg(target_os = "macos")]
fn connect_tcp_fast_open_macos(
    socket: socket2::Socket,
    candidate: SocketAddr,
) -> std::io::Result<TcpConnection> {
    arm_tcp_fast_open_macos(&socket, candidate)?;
    TcpStream::from_std(socket.into()).map(TcpConnection::deferred_fast_open)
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
    bind_socket_interface(
        &socket,
        candidate.is_ipv6(),
        opts.for_peer(candidate.ip()).interface,
    )?;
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
) -> std::io::Result<TcpConnection> {
    let stream = crate::tasks::spawn_blocking(move || {
        let socket = configured_tcp_socket(candidate, opts)?;
        socket.set_write_timeout(Some(opts.timeout.max(Duration::from_millis(1))))?;
        if opts.effective_tfo() {
            arm_tcp_fast_open_macos(&socket, candidate)?;
        } else {
            socket.connect(&socket2::SockAddr::from(candidate))?;
        }
        socket.set_write_timeout(None)?;
        socket.set_nonblocking(true)?;
        Ok::<std::net::TcpStream, std::io::Error>(socket.into())
    })
    .map_err(|error| {
        std::io::Error::other(format!("blocking TCP connect admission failed: {error}"))
    })?
    .await
    .map_err(|error| {
        std::io::Error::other(format!("blocking TCP connect task failed: {error}"))
    })??;
    TcpStream::from_std(stream).map(|stream| {
        if opts.effective_tfo() {
            TcpConnection::deferred_fast_open(stream)
        } else {
            TcpConnection::from(stream)
        }
    })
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
    apply_tcp_ecn(socket, opts.ecn);
    if opts.effective_tfo() {
        enable_tcp_fast_open(socket, opts.tfo_override == Some(true)).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("enable client TCP Fast Open: {error}"),
            )
        })?;
    }
    Ok(())
}

/// `TCP_ENABLE_ECN` from the macOS SDK `<netinet/tcp.h>`.
#[cfg(target_os = "macos")]
const TCP_ENABLE_ECN: libc::c_int = 0x104;

/// Applies an explicit per-connection ECN choice. `Auto` keeps the system
/// default. Other platforms only offer a system-wide TCP ECN setting, so the
/// option has no per-socket effect there.
#[cfg(target_os = "macos")]
fn apply_tcp_ecn(socket: &socket2::Socket, ecn: EcnMode) {
    use std::os::fd::AsRawFd;
    let enabled: libc::c_int = match ecn {
        EcnMode::Auto => return,
        EcnMode::On => 1,
        EcnMode::Off => 0,
    };
    // SAFETY: the socket descriptor is live and `enabled` has the size passed
    // to `setsockopt` for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_ENABLE_ECN,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result != 0 {
        // ECN is a congestion hint; a kernel that refuses it should not
        // fail the connection.
        tracing::debug!(
            error = %std::io::Error::last_os_error(),
            "set TCP ECN"
        );
    }
}

#[cfg(not(target_os = "macos"))]
fn apply_tcp_ecn(_socket: &socket2::Socket, _ecn: EcnMode) {}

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
fn enable_tcp_fast_open(socket: &socket2::Socket, _force: bool) -> std::io::Result<()> {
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

#[cfg(target_os = "macos")]
const TCP_FASTOPEN_FORCE_ENABLE: libc::c_int = 0x218;

#[cfg(target_os = "macos")]
fn enable_tcp_fast_open(socket: &socket2::Socket, force: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    socket.set_nosigpipe(true)?;
    if !force {
        return Ok(());
    }
    let enabled: libc::c_int = 1;
    // XNU's per-socket override bypasses TFO heuristics, not cookie authentication.
    // SAFETY: the descriptor and integer value remain live and have the supplied size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_FASTOPEN_FORCE_ENABLE,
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

// Windows sends SYN data only through ConnectEx, which the async connect does
// not use, so the connection completes a regular handshake, as Linux does
// without a cookie.
#[cfg(windows)]
fn enable_tcp_fast_open(_socket: &socket2::Socket, _force: bool) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    windows
)))]
fn enable_tcp_fast_open(_socket: &socket2::Socket, _force: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "client TCP Fast Open is currently implemented only on Linux, macOS and Windows",
    ))
}

/// Create a nonblocking UDP socket for the requested address family and apply
/// the leaf policy's physical interface binding before the wildcard bind.
pub fn bind_udp_socket_std(ipv6: bool, opts: DialOptions) -> Result<std::net::UdpSocket> {
    let ip = if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    bind_udp_socket_std_at(SocketAddr::new(ip, 0), opts)
}

fn bind_udp_socket_std_at(bind: SocketAddr, opts: DialOptions) -> Result<std::net::UdpSocket> {
    let ipv6 = bind.is_ipv6();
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
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind UDP socket {bind}"))?;
    Ok(socket.into())
}

/// Prefer a forwarded client's source port, falling back when it cannot be bound.
pub fn bind_udp_socket_with_preferred_address(
    bind: SocketAddr,
    opts: DialOptions,
) -> Result<UdpSocket> {
    let socket = bind_udp_preferred(bind, |address| bind_udp_socket_std_at(address, opts))?;
    UdpSocket::from_std(socket).context("register UDP socket with async runtime")
}

fn bind_udp_preferred<T>(
    mut bind: SocketAddr,
    mut bind_once: impl FnMut(SocketAddr) -> Result<T>,
) -> Result<T> {
    match bind_once(bind) {
        Err(_) if bind.port() != 0 => {
            bind.set_port(0);
            bind_once(bind)
        }
        result => result,
    }
}

#[cfg(test)]
mod preferred_port_tests {
    use super::*;

    #[test]
    fn denied_low_source_port_falls_back_and_second_error_is_preserved() {
        let address: SocketAddr = "127.0.0.1:123".parse().unwrap();
        let mut attempts = Vec::new();
        let result = bind_udp_preferred(address, |address| {
            attempts.push(address);
            if address.port() != 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            Ok(address)
        })
        .unwrap();
        assert_eq!(attempts, [address, SocketAddr::new(address.ip(), 0)]);
        assert_eq!(result.port(), 0);
        let error = bind_udp_preferred::<()>(address, |address| {
            Err(std::io::Error::from(if address.port() == 0 {
                std::io::ErrorKind::AddrNotAvailable
            } else {
                std::io::ErrorKind::PermissionDenied
            })
            .into())
        })
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AddrNotAvailable
        );
        let mut calls = 0;
        assert!(
            bind_udp_preferred::<()>(SocketAddr::new(address.ip(), 0), |_| {
                calls += 1;
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
            })
            .is_err()
        );
        assert_eq!(calls, 1);
    }
}

pub fn bind_udp_socket(ipv6: bool, opts: DialOptions) -> Result<UdpSocket> {
    UdpSocket::from_std(bind_udp_socket_std(ipv6, opts)?)
        .context("register UDP socket with async runtime")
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
    let error = match interface_index_by_name(binding.name()) {
        Ok(index) => return Ok(Some(index)),
        Err(error) => error,
    };
    if error.kind() == std::io::ErrorKind::Unsupported {
        if binding.allow_other() {
            return Ok(None);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "interface binding for `{}` is unsupported on this platform",
                binding.name()
            ),
        ));
    }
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

/// Resolves an interface name to its OS index. Unix uses the kernel name;
/// Windows uses the interface alias.
#[cfg(unix)]
pub fn interface_index_by_name(name: &str) -> std::io::Result<NonZeroU32> {
    let name =
        CString::new(name).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `name` is a live, NUL-terminated C string for the duration
    // of the libc call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    NonZeroU32::new(index).ok_or_else(std::io::Error::last_os_error)
}

/// Windows interfaces are named by alias, the friendly name shown in network
/// settings (for example `Wi-Fi` or `Ethernet`).
#[cfg(windows)]
pub fn interface_index_by_name(name: &str) -> std::io::Result<NonZeroU32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };

    let alias = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    // SAFETY: `alias` is a terminated UTF-16 string and both out-pointers are
    // live locals for the duration of the calls.
    unsafe {
        let mut luid = std::mem::zeroed();
        let status = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid);
        if status != NO_ERROR {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let mut index = 0;
        let status = ConvertInterfaceLuidToIndex(&luid, &mut index);
        if status != NO_ERROR {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        NonZeroU32::new(index).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    }
}

#[cfg(not(any(unix, windows)))]
pub fn interface_index_by_name(_name: &str) -> std::io::Result<NonZeroU32> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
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

/// `IP_UNICAST_IF` takes the IPv4 index in network byte order and the IPv6
/// index in host byte order.
#[cfg(windows)]
fn bind_socket_interface_index(
    socket: &socket2::Socket,
    ipv6: bool,
    index: NonZeroU32,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
        setsockopt,
    };

    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
    };
    // SAFETY: the socket is open for the duration of the call and the option
    // value is a live `u32` of the length passed.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if status == SOCKET_ERROR {
        // SAFETY: reads the calling thread's last Winsock error.
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }));
    }
    Ok(())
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
    target_os = "watchos",
    windows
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

pub fn interleave_address_families(
    candidates: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    interleave_families_limited(
        candidates,
        SocketAddr::is_ipv6,
        MAX_TCP_DIAL_CANDIDATES,
        MAX_TCP_DIAL_CANDIDATES,
    )
}

pub fn order_dial_candidates(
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

pub fn interleave_families_limited<T, F>(
    values: impl IntoIterator<Item = T>,
    is_ipv6: F,
    family_limit: usize,
    total_limit: usize,
) -> Vec<T>
where
    T: Copy + Eq,
    F: Fn(&T) -> bool,
{
    if family_limit == 0 || total_limit == 0 {
        return Vec::new();
    }

    // Keep at most `family_limit` entries from either family while scanning.
    // This preserves the resolver's first-family preference and intra-family
    // order without letting a long run of one family hide the other behind the
    // final total cap. Equal values share a family, so a bounded scan of that
    // family's queue deduplicates without a hash set.
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    let mut first_is_ipv6 = None;
    for value in values {
        let queue = if is_ipv6(&value) {
            &mut ipv6
        } else {
            &mut ipv4
        };
        if queue.len() >= family_limit || queue.contains(&value) {
            continue;
        }
        first_is_ipv6.get_or_insert_with(|| is_ipv6(&value));
        queue.push(value);
        if ipv4.len() == family_limit && ipv6.len() == family_limit {
            break;
        }
    }

    // A single family needs no interleaving; reuse its queue.
    if ipv4.is_empty() || ipv6.is_empty() {
        let mut only = if ipv4.is_empty() { ipv6 } else { ipv4 };
        only.truncate(total_limit);
        return only;
    }
    let (first, second) = if first_is_ipv6 == Some(true) {
        (ipv6, ipv4)
    } else {
        (ipv4, ipv6)
    };
    let mut ordered = Vec::with_capacity(total_limit.min(first.len() + second.len()));
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    while ordered.len() < total_limit {
        let Some(candidate) = first.next().or_else(|| second.next()) else {
            break;
        };
        ordered.push(candidate);
        std::mem::swap(&mut first, &mut second);
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_fast_open_override_preserves_leaf_settings_and_pool_identity() {
        for requested in [false, true] {
            let original = DialOptions::default().with_tcp_settings(requested, Some(0xb8));
            for forced in [false, true] {
                let overridden = original.with_tfo_override(Some(forced));
                assert_eq!(overridden.tfo, requested);
                assert_eq!(overridden.effective_tfo(), forced);
                assert_eq!(overridden.tos, Some(0xb8));
                assert_ne!(overridden.physical_identity(), original.physical_identity());
                assert_eq!(
                    overridden.with_tfo_override(None).physical_identity(),
                    original.physical_identity()
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_forced_tcp_fast_open_uses_only_the_socket_override() {
        use std::os::fd::AsRawFd;
        for value in [None, Some(false), Some(true)] {
            let opts = DialOptions::default()
                .with_tcp_settings(true, None)
                .with_tfo_override(value);
            let socket = configured_tcp_socket("127.0.0.1:9".parse().unwrap(), opts).unwrap();
            let mut enabled: libc::c_int = 0;
            let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
            // SAFETY: the owned descriptor and correctly sized output buffer are live.
            let result = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_FASTOPEN_FORCE_ENABLE,
                    (&mut enabled as *mut libc::c_int).cast(),
                    &mut length,
                )
            };
            assert_eq!(result, 0);
            assert_eq!(enabled, i32::from(value == Some(true)));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_tcp_fast_open_transfers_first_write_and_server_first_without_duplicates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            for (force, blocking) in [
                (None, false),
                (Some(true), false),
                (None, true),
                (Some(true), true),
            ] {
                for server_first in [false, true] {
                    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let server = tokio::spawn(async move {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        if server_first {
                            stream.write_all(b"banner").await.unwrap();
                        }
                        let mut request = [0; 7];
                        stream.read_exact(&mut request).await.unwrap();
                        assert_eq!(&request, b"request");
                        stream.write_all(b"reply").await.unwrap();
                        let mut extra = [0; 1];
                        assert_eq!(stream.read(&mut extra).await.unwrap(), 0);
                    });
                    let client = async {
                        let options = DialOptions::default()
                            .with_tcp_settings(true, None)
                            .with_tfo_override(force);
                        let mut stream = if blocking {
                            connect_tcp_candidate_blocking(address, options).await
                        } else {
                            connect_tcp_candidate(address, options).await
                        }
                        .unwrap();
                        if server_first {
                            let mut banner = [0; 6];
                            stream.read_exact(&mut banner).await.unwrap();
                            assert_eq!(&banner, b"banner");
                        }
                        stream.write_all(b"request").await.unwrap();
                        let mut reply = [0; 5];
                        stream.read_exact(&mut reply).await.unwrap();
                        assert_eq!(&reply, b"reply");
                        assert_eq!(stream.peer_addr().unwrap(), address);
                        stream.shutdown().await.unwrap();
                        server.await.unwrap();
                    };
                    tokio::time::timeout(Duration::from_secs(2), client)
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{bind} force={force:?} server_first={server_first}: {error}")
                        });
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_tcp_fast_open_retries_a_refused_candidate_before_application_io() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (bind, force) in [
            ("127.0.0.1:0", None),
            ("[::1]:0", None),
            ("127.0.0.1:0", Some(true)),
            ("[::1]:0", Some(true)),
            ("127.0.0.1:0", Some(false)),
        ] {
            for read_first in [false, true] {
                let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
                let live = listener.local_addr().unwrap();
                let dead = SocketAddr::new(
                    if live.is_ipv4() {
                        Ipv6Addr::LOCALHOST.into()
                    } else {
                        Ipv4Addr::LOCALHOST.into()
                    },
                    live.port(),
                );
                let reservation = tokio::net::TcpListener::bind(dead).await.unwrap();
                drop(reservation);
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    if read_first {
                        stream.write_all(b"banner").await.unwrap();
                    }
                    let mut request = [0; 7];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request, b"request");
                    stream.write_all(b"reply").await.unwrap();
                });
                let attempt = async {
                    let connection = connect_candidates(
                        "proxy.example.test",
                        live.port(),
                        vec![dead, live],
                        DialOptions {
                            ipv6: true,
                            ..Default::default()
                        }
                        .with_tcp_settings(true, None)
                        .with_tfo_override(force),
                    )
                    .await?;
                    assert_eq!(connection.peer_addr().unwrap(), live);
                    let counters = Arc::new(crate::PhysicalTrafficCounters::default());
                    let mut stream = crate::MeteredStream::new(connection, counters.clone());
                    if read_first {
                        let mut banner = [0; 6];
                        stream.read_exact(&mut banner).await?;
                        assert_eq!(&banner, b"banner");
                    }
                    stream
                        .write_all(b"request")
                        .await
                        .context("first application write")?;
                    let mut reply = [0; 5];
                    stream
                        .read_exact(&mut reply)
                        .await
                        .context("reply read after accepted write")?;
                    assert_eq!(&reply, b"reply");
                    assert_eq!(stream.get_ref().peer_addr().unwrap(), live);
                    assert_eq!(
                        counters.snapshot(),
                        crate::PhysicalTrafficSnapshot {
                            sent_bytes: 7,
                            received_bytes: if read_first { 11 } else { 5 },
                        }
                    );
                    Ok::<_, anyhow::Error>(())
                };
                let result = tokio::time::timeout(Duration::from_secs(2), attempt).await;
                if !matches!(result, Ok(Ok(()))) {
                    server.abort();
                }
                assert!(
                    matches!(result, Ok(Ok(()))),
                    "read_first={read_first}: {result:?}"
                );
                server.await.unwrap();
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_multi_address_fast_open_reports_all_refusals_before_writes() {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4 = first.local_addr().unwrap();
        let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), v4.port());
        let second = tokio::net::TcpListener::bind(v6).await.unwrap();
        drop((first, second));
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            connect_candidates(
                "proxy.example.test",
                v4.port(),
                vec![v6, v4],
                DialOptions {
                    ipv6: true,
                    ..Default::default()
                }
                .with_tfo_override(Some(true)),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(
            result.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_multi_address_fast_open_does_not_retry_a_selected_peer_on_eof() {
        use tokio::io::AsyncReadExt;
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4 = first.local_addr().unwrap();
        let second = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, v4.port()))
            .await
            .unwrap();
        let v6 = second.local_addr().unwrap();
        let mut client = connect_candidates(
            "proxy.example.test",
            v4.port(),
            vec![v4, v6],
            DialOptions {
                ipv6: true,
                ..Default::default()
            }
            .with_tfo_override(Some(true)),
        )
        .await
        .unwrap();
        let (peer, _) = first.accept().await.unwrap();
        assert_eq!(client.peer_addr().unwrap(), v4);
        drop(peer);
        let mut output = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read(&mut output))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(futures_util::poll!(Box::pin(second.accept())).is_pending());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_tcp_fast_open_refused_connections_report_errors_during_io() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            for read_first in [false, true] {
                let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
                let address = listener.local_addr().unwrap();
                drop(listener);
                let attempt = async {
                    let mut stream = connect_tcp_candidate(
                        address,
                        DialOptions::default().with_tcp_settings(true, None),
                    )
                    .await?;
                    if !read_first {
                        stream.write_all(b"request").await?;
                    }
                    stream.read_u8().await.map(|_| ())
                };
                let error = tokio::time::timeout(Duration::from_secs(2), attempt)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_tcp_fast_open_handles_backpressure_cancelled_read_and_metering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connection = connect_tcp_candidate(
            address,
            DialOptions::default().with_tcp_settings(true, None),
        )
        .await
        .unwrap();
        socket2::SockRef::from(connection.get_ref())
            .set_send_buffer_size(4096)
            .unwrap();
        let counters = Arc::new(crate::PhysicalTrafficCounters::default());
        let mut stream = crate::MeteredStream::new(connection, counters.clone());
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
        let mut byte = [0];
        let mut read = Box::pin(stream.read(&mut byte));
        assert!(futures_util::poll!(&mut read).is_pending());
        drop(read);
        assert_eq!(
            counters.snapshot(),
            crate::PhysicalTrafficSnapshot::default()
        );
        let (mut peer, _) = listener.accept().await.unwrap();
        let payload = vec![0x5a; 1024 * 1024];
        let exchange = async {
            let client = async {
                let first = stream
                    .write_vectored(&[
                        std::io::IoSlice::new(&[]),
                        std::io::IoSlice::new(&payload[..2]),
                        std::io::IoSlice::new(&payload[2..4]),
                    ])
                    .await
                    .unwrap();
                assert!((1..=4).contains(&first));
                stream.write_all(&payload[first..]).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"reply");
            };
            let server = async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, payload);
                peer.write_all(b"reply").await.unwrap();
                peer.shutdown().await.unwrap();
            };
            tokio::join!(client, server);
        };
        tokio::time::timeout(Duration::from_secs(3), exchange)
            .await
            .unwrap();
        assert_eq!(
            counters.snapshot(),
            crate::PhysicalTrafficSnapshot {
                sent_bytes: payload.len() as u64,
                received_bytes: 5
            }
        );
    }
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

    #[test]
    fn loopback_peers_drop_interface_binding() {
        let binding = InterfaceBinding::new("spike-test0", false, false).unwrap();
        let opts = DialOptions::default().with_interface(Some(binding));
        for peer in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(
                opts.for_peer(peer.parse().unwrap()).interface,
                None,
                "{peer}"
            );
        }
        for peer in ["192.0.2.1", "2001:db8::1"] {
            assert_eq!(
                opts.for_peer(peer.parse().unwrap()).interface,
                Some(binding),
                "{peer}"
            );
        }
    }

    /// First non-loopback interface reported by the OS, if any.
    #[cfg(target_os = "macos")]
    fn physical_interface() -> Option<InterfaceBinding> {
        // SAFETY: `if_nameindex` returns a list terminated by a zero entry,
        // which stays valid until the matching `if_freenameindex`.
        unsafe {
            let list = libc::if_nameindex();
            if list.is_null() {
                return None;
            }
            let mut entry = list;
            let mut found = None;
            while (*entry).if_index != 0 {
                let name = std::ffi::CStr::from_ptr((*entry).if_name).to_string_lossy();
                if !name.starts_with("lo") {
                    found = InterfaceBinding::new(&name, false, false).ok();
                    break;
                }
                entry = entry.add(1);
            }
            libc::if_freenameindex(list);
            found
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn interface_bound_sockets_still_reach_loopback() {
        let Some(binding) = physical_interface() else {
            return;
        };
        let opts = DialOptions::default().with_interface(Some(binding));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        connect_candidates("localhost", target.port(), vec![target], opts)
            .await
            .unwrap();

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = bind_udp_socket(false, opts.for_peer(target.ip())).unwrap();
        sender.send_to(b"ping", target).await.unwrap();
        let mut buf = [0_u8; 4];
        let (len, _) = receiver.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"ping");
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

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tcp_socket_applies_explicit_ecn_and_leaves_auto_alone() {
        use std::os::fd::AsRawFd;
        fn ecn(mode: EcnMode) -> (libc::c_int, libc::c_int) {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .unwrap();
            let read = |socket: &socket2::Socket| {
                let mut enabled: libc::c_int = -1;
                let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
                // SAFETY: the socket descriptor and output pointers remain
                // valid for the call and `length` describes the destination.
                let result = unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        TCP_ENABLE_ECN,
                        (&mut enabled as *mut libc::c_int).cast(),
                        &mut length,
                    )
                };
                assert_eq!(result, 0);
                enabled
            };
            let before = read(&socket);
            apply_tcp_socket_settings(&socket, false, DialOptions::default().with_ecn(mode))
                .unwrap();
            (before, read(&socket))
        }

        let (default, auto) = ecn(EcnMode::Auto);
        assert_eq!(auto, default);
        assert_eq!(ecn(EcnMode::On).1, 1);
        assert_eq!(ecn(EcnMode::Off).1, 0);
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
    fn family_ordering_dedups_caps_and_drains_the_longer_family() {
        let ip = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
        let order = |values: &[&str], family: usize, total: usize| {
            interleave_families_limited(
                values.iter().map(|v| ip(v)),
                |a| a.is_ipv6(),
                family,
                total,
            )
        };
        assert_eq!(
            order(&["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"], 32, 2),
            [ip("192.0.2.1"), ip("192.0.2.2")]
        );
        assert_eq!(
            order(
                &["192.0.2.1", "2001:db8::1", "192.0.2.2", "192.0.2.3"],
                32,
                32
            ),
            [
                ip("192.0.2.1"),
                ip("2001:db8::1"),
                ip("192.0.2.2"),
                ip("192.0.2.3")
            ]
        );
        assert_eq!(
            order(&["2001:db8::1", "2001:db8::2"], 1, 32),
            [ip("2001:db8::1")]
        );
        assert!(order(&[], 32, 32).is_empty());
        assert!(order(&["192.0.2.1"], 0, 32).is_empty());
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
}
