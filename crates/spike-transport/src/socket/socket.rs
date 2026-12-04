//! Physical socket settings and bounded address racing. No DNS or policy lookup.

use crate::TcpConnection;
use anyhow::{Context, Result, bail};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::CString;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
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
    /// Explicit timeout override for opening a QUIC proxy session.
    pub quic_handshake_timeout: Option<Duration>,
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
            quic_handshake_timeout: None,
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
    let dial_opts = effective_candidate_dial_opts(opts, candidates.len());
    let stream = race_candidates(
        candidates,
        opts.ip_version
            .preferred_ipv6()
            .map(|_| PREFERRED_FAMILY_FALLBACK_DELAY),
        |candidate| async move {
            let result = async {
                let stream = connect_tcp_candidate(candidate, dial_opts).await?;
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
    stream.record_retransmission_socket();
    Ok(stream)
}

fn effective_candidate_dial_opts(opts: DialOptions, candidate_count: usize) -> DialOptions {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    if candidate_count > 1 && opts.effective_tfo() {
        // TCP_FASTOPEN_CONNECT makes connect() succeed immediately before SYN
        // is sent, which would short-circuit multi-candidate racing onto an
        // unreachable first address.
        return opts.with_tfo_override(Some(false));
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let _ = candidate_count;
    opts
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
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let result = TcpSocket::from_std_stream(socket.into())
        .connect(candidate)
        .await
        .map(|stream| {
            if opts.effective_tfo() {
                TcpConnection::deferred_fast_open(stream)
            } else {
                TcpConnection::from(stream)
            }
        });
    #[cfg(not(any(target_os = "macos", target_os = "android", target_os = "linux")))]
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

const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "cygwin",
    target_os = "nuttx",
))]
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Best-effort outbound UDP socket buffer size (4 MiB, falling back to 2 MiB
/// on kernels with tighter `maxsockbuf` limits).
const UDP_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;
const UDP_SOCKET_BUFFER_FALLBACK: usize = 2 * 1024 * 1024;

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
    apply_tcp_keepalive(socket);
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

fn apply_tcp_keepalive(socket: &socket2::Socket) {
    let keepalive = socket2::TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE);
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "cygwin",
        target_os = "nuttx",
    ))]
    let keepalive = keepalive.with_interval(TCP_KEEPALIVE_INTERVAL);

    if let Err(error) = socket.set_tcp_keepalive(&keepalive) {
        tracing::debug!(%error, "set TCP keepalive parameters");
        if let Err(fallback_error) = socket.set_keepalive(true) {
            tracing::debug!(error = %fallback_error, "enable TCP SO_KEEPALIVE");
        }
    }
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
    if ipv6 {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on UDP socket")?;
    }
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
    enlarge_udp_socket_buffers(&socket);
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind UDP socket {bind}"))?;
    Ok(socket.into())
}

fn enlarge_udp_socket_buffers(socket: &socket2::Socket) {
    enlarge_socket_buffer(
        socket.recv_buffer_size(),
        |size| socket.set_recv_buffer_size(size),
        "SO_RCVBUF",
    );
    enlarge_socket_buffer(
        socket.send_buffer_size(),
        |size| socket.set_send_buffer_size(size),
        "SO_SNDBUF",
    );
}

fn enlarge_socket_buffer(
    current: std::io::Result<usize>,
    mut set: impl FnMut(usize) -> std::io::Result<()>,
    option: &str,
) {
    let current = current.unwrap_or(0);
    if current >= UDP_SOCKET_BUFFER_SIZE {
        return;
    }
    for target in [UDP_SOCKET_BUFFER_SIZE, UDP_SOCKET_BUFFER_FALLBACK] {
        if current >= target {
            return;
        }
        match set(target) {
            Ok(()) => return,
            Err(error) => {
                tracing::debug!(
                    option,
                    target,
                    %error,
                    "best-effort UDP socket buffer resize skipped"
                );
            }
        }
    }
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
    let mut entered_alternate_family = false;
    let started = tokio::time::Instant::now();
    let mut attempts = FuturesUnordered::new();
    attempts.push(connect(first));
    let delay = tokio::time::sleep_until(next_candidate_deadline(
        pending.as_slice().first(),
        first_is_ipv6,
        entered_alternate_family,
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
                                if next.is_ipv6() != first_is_ipv6 {
                                    entered_alternate_family = true;
                                }
                                attempts.push(connect(next));
                                reset_candidate_delay(
                                    delay.as_mut(),
                                    pending.as_slice().first(),
                                    first_is_ipv6,
                                    entered_alternate_family,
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
                    if next.is_ipv6() != first_is_ipv6 {
                        entered_alternate_family = true;
                    }
                    attempts.push(connect(next));
                    reset_candidate_delay(
                        delay.as_mut(),
                        pending.as_slice().first(),
                        first_is_ipv6,
                        entered_alternate_family,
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
    entered_alternate_family: bool,
    started: tokio::time::Instant,
    alternate_family_delay: Option<Duration>,
) {
    delay.as_mut().reset(next_candidate_deadline(
        next,
        first_is_ipv6,
        entered_alternate_family,
        started,
        alternate_family_delay,
    ));
}

fn next_candidate_deadline(
    next: Option<&SocketAddr>,
    first_is_ipv6: bool,
    entered_alternate_family: bool,
    started: tokio::time::Instant,
    alternate_family_delay: Option<Duration>,
) -> tokio::time::Instant {
    alternate_family_delay
        .filter(|_| {
            !entered_alternate_family && next.is_some_and(|next| next.is_ipv6() != first_is_ipv6)
        })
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
#[path = "socket_tests.rs"]
mod tests;
