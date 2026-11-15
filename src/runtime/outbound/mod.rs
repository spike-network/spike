//! Outbound connectors: DIRECT, REJECT, HTTP, SOCKS5, Shadowsocks, Trojan.

pub(crate) mod anytls;
pub(crate) mod brutal;
pub(crate) mod child_lifecycle;
pub(crate) mod connect_udp;
pub(crate) mod external;
pub(crate) mod h2_connect;
pub(crate) mod h3_connect;
mod history;
pub(crate) mod hysteria2;
pub(crate) mod pool_metrics;
pub(crate) mod port_hopping;
pub(crate) mod proxy_headers;
pub(crate) mod quic_session;
pub(crate) mod quinn_datagram;
pub(crate) mod shadow_tls;
mod simple_obfs;
mod sip003;
pub(crate) mod snell;
pub(crate) mod ss;
pub(crate) mod ssh;
pub(crate) mod tailscale;
pub(crate) use crate::runtime::transport::tcp_retransmission;
pub(crate) mod trojan;
pub(crate) mod tuic;
pub(crate) mod vless;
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
use crate::runtime::transport::PolicyDatagram;
pub(crate) use crate::runtime::transport::socket::{
    MAX_TCP_DIAL_CANDIDATES, PhysicalDialIdentity, bind_udp_socket,
};
use crate::runtime::transport::socket::{
    connect_candidates, interleave_families_limited, order_dial_candidates,
};
use anyhow::{Context, Result, bail};
pub use spike_transport::{DialOptions, EcnMode, InterfaceBinding, IpVersion};
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::lookup_host;

// Resolution happens before the final DIRECT leaf sees `DialOptions`. Retain
// one complete dial budget per address family so disabling IPv6 later does not
// leave only half of the IPv4 candidates from a mixed A/AAAA response.
const MAX_RESOLVED_ADDRESSES: usize = MAX_TCP_DIAL_CANDIDATES * 2;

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockQuicMode {
    #[default]
    Auto,
    On,
    Off,
    Adaptive,
}

impl BlockQuicMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "yes" | "1" => Ok(Self::On),
            "off" | "false" | "no" | "0" => Ok(Self::Off),
            "adaptive" => Ok(Self::Adaptive),
            value => bail!("invalid block-quic `{value}`; expected auto, on, off, or adaptive"),
        }
    }
}

fn terminate_owned_child(
    mut child: tokio::process::Child,
    process_group_id: Option<i32>,
    lease: Option<child_lifecycle::ChildLease>,
    cleanups: Vec<child_lifecycle::ChildExitCleanup>,
) {
    #[cfg(unix)]
    if child.id().is_some()
        && let Some(process_group_id) = process_group_id
    {
        // The child remains owned until the reaper observes its exit, so the
        // PID/PGID cannot be reused before this group signal is issued.
        unsafe {
            libc::kill(-process_group_id, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = process_group_id;
    let _ = child.start_kill();

    let job = ChildReapJob {
        child,
        lease,
        cleanups,
    };
    match child_reaper().try_send(job) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(job))
        | Err(std::sync::mpsc::TrySendError::Disconnected(job)) => {
            let _ = std::thread::Builder::new()
                .name("spike-child-reaper-overflow".into())
                .spawn(move || reap_child_blocking(job));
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

struct ChildReapJob {
    child: tokio::process::Child,
    lease: Option<child_lifecycle::ChildLease>,
    cleanups: Vec<child_lifecycle::ChildExitCleanup>,
}

fn child_reaper() -> &'static std::sync::mpsc::SyncSender<ChildReapJob> {
    static REAPER: std::sync::OnceLock<std::sync::mpsc::SyncSender<ChildReapJob>> =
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

fn reap_child_blocking(mut job: ChildReapJob) {
    for _ in 0..100 {
        if acknowledge_child_exit(&mut job) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A caller's bounded retirement wait may expire, but ownership must not.
    // Move a slow exit off the shared queue and retain its receipt until wait
    // actually observes termination (or fails visibly).
    let _ = std::thread::Builder::new()
        .name("spike-child-reaper-slow".into())
        .spawn(move || {
            while !acknowledge_child_exit(&mut job) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
}

fn acknowledge_child_exit(job: &mut ChildReapJob) -> bool {
    match job.child.try_wait() {
        Ok(Some(_)) => {
            let complete =
                child_lifecycle::finish_child_cleanups(std::mem::take(&mut job.cleanups));
            if let Some(lease) = job.lease.take() {
                lease.complete(complete);
            }
            true
        }
        Err(error) => {
            tracing::warn!(%error, "connector child exit was not acknowledged");
            true
        }
        Ok(None) => false,
    }
}

#[cfg(test)]
mod pending_write_tests {
    use spike_transport::finish_pending_write;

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
        super::terminate_owned_child(child, None, None, Vec::new());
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
pub(crate) type PhysicalTcpStream = spike_transport::MeteredStream<spike_transport::TcpConnection>;

pub async fn tcp_connect(host: &str, port: u16, opts: DialOptions) -> Result<PhysicalTcpStream> {
    tcp_connect_with_addresses(host, port, opts, ResolvedAddresses::Unresolved).await
}

/// Like [`tcp_connect`], with the explicit resolution state produced during
/// rule matching or encrypted-DNS endpoint bootstrap.
pub(crate) async fn tcp_connect_with_addresses(
    host: &str,
    port: u16,
    opts: DialOptions,
    resolved: ResolvedAddresses,
) -> Result<PhysicalTcpStream> {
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
) -> Result<PhysicalTcpStream> {
    let (authoritative, allow_selected_ipv6) = match resolved {
        ResolvedAddresses::Unresolved => (None, false),
        ResolvedAddresses::Deferred(resolver) => {
            if let Some(binding) = opts.interface.filter(InterfaceBinding::dns_follow) {
                (
                    Some(
                        resolver
                            .resolve_system_bound(host, opts.ipv6_enabled(), binding)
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
    let stream = connect_candidates(host, port, candidates, opts).await?;
    Ok(spike_transport::TcpTrafficContext::capture().meter_connection(stream))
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

    if let Some(context) = crate::runtime::dns::ConnectorDnsContext::current()
        && let Some(resolver) = &context.proxy_resolver
    {
        let resolver = resolver
            .upgrade()
            .context("proxy DNS snapshot is no longer available")?;
        let addresses = resolver
            .resolve_proxy_endpoint(
                host,
                opts.ipv6_enabled(),
                opts.interface.filter(InterfaceBinding::dns_follow),
                opts.tfo_override,
            )
            .await?;
        let candidates = order_dial_candidates(
            addresses
                .into_iter()
                .filter(|ip| opts.ip_version.allows(*ip, opts.ipv6))
                .map(|ip| SocketAddr::new(ip, port)),
            opts.ip_version,
        );
        if candidates.is_empty() {
            bail!("configured proxy DNS returned no usable addresses for {host}:{port}");
        }
        return Ok(candidates);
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
        let dns_follow = opts.interface.filter(InterfaceBinding::dns_follow);
        // Legacy protocol connectors sometimes carry only DialOptions. While
        // this process hosts helper TUN, native lookup_host would query our
        // own stub. Use the runtime-owned weak snapshot instead. Both wire
        // paths reuse an answer until its TTL expires; lookup_host is left to
        // the OS resolver's own cache.
        if let Some(context) = crate::runtime::dns::active_capture_dns() {
            let addresses = context
                .with_tfo_override(opts.tfo_override)
                .endpoint_addresses(host, opts.ipv6_enabled(), dns_follow)
                .await?;
            let candidates = order_dial_candidates(
                addresses
                    .into_iter()
                    .filter(|ip| opts.ip_version.allows(*ip, opts.ipv6))
                    .map(|ip| SocketAddr::new(ip, port)),
                opts.ip_version,
            );
            if candidates.is_empty() {
                bail!("captured system DNS returned no addresses for {host}:{port}");
            }
            return Ok(candidates); // never fall back to the managed OS resolver
        }
        if let Some(binding) = dns_follow {
            candidates = order_dial_candidates(
                crate::runtime::dns::endpoint_addresses_on_interface(
                    host,
                    opts.ipv6_enabled(),
                    binding,
                    opts.tfo_override,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
        ws_http_upgrade: bool,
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
        /// simple-obfs (`http` | `tls`) or authenticated v4 `ech-tls`.
        obfs: Option<String>,
        obfs_host: Option<String>,
        obfs_uri: Option<String>,
        ech_config: Option<snell::ech::Config>,
        udp_relay: bool,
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
        cdn: Option<crate::profile::AnyTlsCdn>,
        udp_relay: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// AEAD (true) or legacy alterId (false) handshake (`vmess-aead`).
        aead: bool,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
        ws_http_upgrade: bool,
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
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        port_hopping: Option<PortHoppingConfig>,
    },
    Ssh(ssh::SshConfig),
    WireGuard(Arc<wireguard::WireGuardConfig>),
    Tailscale(Arc<tailscale::TailscaleConfig>),
    /// Boxed so the enum stays small in large policy tables.
    Vless(Box<vless::VlessConfig>),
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
            Self::Vless(_) => "vless",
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
            Outbound::Vless(config) => Some((config.server.as_str(), config.port)),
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
    /// `block-quic=auto` allows QUIC on these leaves outright instead of
    /// probing, which would also delay QUIC-native policies themselves.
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
            Self::AnyTls { udp_relay, .. } => *udp_relay,
            Self::Masque { .. } => true,
            Self::WireGuard(_) | Self::Tailscale(_) => true,
            Self::External(config) => config.udp_relay(),
            Self::Socks5 { udp_relay, .. } => *udp_relay,
            Self::Shadowsocks {
                udp_relay, plugin, ..
            } => *udp_relay && plugin.is_none(),
            Self::Snell {
                version, udp_relay, ..
            } => *version >= 3 && *udp_relay,
            Self::Trojan { .. }
            | Self::SnellV6 { .. }
            | Self::Vmess { .. }
            | Self::Vless(_)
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
                stream =
                    crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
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
            ws_http_upgrade,
        } => {
            if let Some(t) = transport {
                let (server_name, _) =
                    crate::runtime::transport::tls::resolve_sni(server, sni.as_deref());
                let mut stream =
                    crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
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
                        crate::runtime::outbound::ws::parse_ws_headers(ws_headers.as_deref())?;
                    stream = crate::runtime::outbound::ws::upgrade_transport(
                        stream,
                        server_name,
                        *port,
                        path,
                        &headers,
                        *ws_http_upgrade,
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
                    *ws_http_upgrade,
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
            ech_config,
            ..
        } => {
            if let Some(config) = ech_config {
                let mut pending = transport;
                let provided = pending.is_some();
                return snell::ech::dial(
                    snell::ech::Options {
                        scope: reuse_scope,
                        server,
                        port: *port,
                        psk,
                        sni: obfs_host.as_deref().unwrap_or(server),
                        config,
                        reuse: *reuse,
                        physical: opts.physical_identity(),
                        timeout: opts.timeout,
                    },
                    target_host,
                    target_port,
                    |_| None,
                    || {
                        let stream = pending.take();
                        async move {
                            if let Some(stream) = stream {
                                return Ok(stream);
                            }
                            if provided {
                                anyhow::bail!(
                                    "ECH retry requires a repeatable underlying transport"
                                );
                            }
                            tcp_connect(server, *port, opts).await.map(AnyStream::new)
                        }
                    },
                )
                .await;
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
            cdn,
            udp_relay: _,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            reuse,
        } => {
            if let Some(t) = transport {
                let t = anytls::wrap_carrier(
                    t,
                    server,
                    *port,
                    cdn.as_ref(),
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                    opts.timeout,
                )
                .await
                .context("anytls TLS over underlying-proxy")?;
                anytls::dial_anytls_over(t, password, target_host, target_port, opts.timeout).await
            } else {
                anytls::dial_anytls(
                    server,
                    *port,
                    password,
                    cdn.as_ref(),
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
            ws_http_upgrade,
        } => {
            if let Some(mut t) = transport {
                if *tls {
                    t = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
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
                        crate::runtime::outbound::ws::parse_ws_headers(ws_headers.as_deref())?;
                    let (websocket_host, _) =
                        crate::runtime::transport::tls::resolve_sni(server, sni.as_deref());
                    t = crate::runtime::outbound::ws::upgrade_transport(
                        t,
                        websocket_host,
                        *port,
                        path,
                        &headers,
                        *ws_http_upgrade,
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
                    *ws_http_upgrade,
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        Outbound::Vless(config) => {
            let stream = vless::connect(config, transport, opts).await?;
            vless::dial_over(stream, &config.id, target_host, target_port).await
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
        stream = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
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

/// A SOCKS5 server answered a request with a non-zero REP code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Socks5Rejected {
    pub(crate) code: u8,
}

impl Socks5Rejected {
    /// The RFC 1928 meaning of the reply code.
    pub(crate) fn reason(self) -> &'static str {
        match self.code {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unassigned reply code",
        }
    }
}

impl std::fmt::Display for Socks5Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SOCKS5 server rejected the request: {} (code {})",
            self.reason(),
            self.code
        )
    }
}

impl std::error::Error for Socks5Rejected {}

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

    // A rejecting server may close right after VER and REP, so the reason is
    // read before the rest of the reply.
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr[..2]).await?;
    if hdr[0] != 0x05 {
        bail!("bad SOCKS5 connect response");
    }
    if hdr[1] != 0x00 {
        return Err(Socks5Rejected { code: hdr[1] }.into());
    }
    stream.read_exact(&mut hdr[2..]).await?;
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
    use crate::runtime::transport::socket::interleave_address_families;

    #[tokio::test]
    async fn socks5_connect_reports_the_server_rejection_reason() {
        for (reply, code, reason) in [
            (&[0x05, 0x05][..], 5, "connection refused"),
            (
                &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0][..],
                4,
                "host unreachable",
            ),
            (&[0x05, 0x02][..], 2, "connection not allowed by ruleset"),
            (&[0x05, 0x7f][..], 0x7f, "unassigned reply code"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            let reply = reply.to_vec();
            let server = tokio::spawn(async move {
                let mut request = [0u8; 4 + 1 + 16 + 2];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&reply).await.unwrap();
            });
            let error = socks5_connect(&mut client, "origin.example.test", 443)
                .await
                .unwrap_err();
            server.await.unwrap();
            let rejected = error.downcast_ref::<Socks5Rejected>().unwrap();
            assert_eq!(rejected.code, code);
            assert!(error.to_string().contains(reason), "{error}");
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
        assert!(stream.get_ref().peer_addr().unwrap().ip().is_ipv6());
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

        assert_eq!(
            stream.get_ref().peer_addr().unwrap().ip().to_string(),
            "127.0.0.1"
        );
        accept.await.unwrap();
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
                ws_http_upgrade: false,
            },
            Outbound::AnyTls {
                server: "proxy.example".into(),
                port: 443,
                password: "test-password".into(),
                cdn: None,
                udp_relay: true,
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
                ws_http_upgrade: false,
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
