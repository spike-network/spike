//! Address resolution and physical TCP connection helpers backed by [`DnsResolver`].

use super::connector_context::DeferredHostResolver;
use crate::runtime::transport::socket::{
    MAX_TCP_DIAL_CANDIDATES, connect_candidates, interleave_families_limited, order_dial_candidates,
};
use anyhow::{Context, Result, bail};
use spike_transport::{DialOptions, InterfaceBinding};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::lookup_host;

const MAX_RESOLVED_ADDRESSES: usize = MAX_TCP_DIAL_CANDIDATES * 2;

/// Resolution state carried from routing to the final DIRECT leaf.
///
/// `Resolved([])` is intentionally distinct from `Unresolved`: the former
/// means the configured resolver was consulted and failed, so DIRECT must not
/// leak the hostname to the system resolver as a fallback.
#[derive(Clone, Default)]
pub enum ResolvedAddresses {
    #[default]
    Unresolved,
    Deferred(Arc<dyn DeferredHostResolver>),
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

    /// A single literal needs no deduplication or family interleaving.
    /// Unlike a selected endpoint it still follows the ordinary IPv6 setting.
    pub(crate) fn literal(address: std::net::IpAddr) -> Self {
        Self::Resolved {
            addresses: Arc::from([address]),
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

    pub(crate) fn deferred<R: DeferredHostResolver + 'static>(resolver: Arc<R>) -> Self {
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
        && let Some(resolver) = context.proxy_resolver()
    {
        let resolver = resolver?;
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

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use crate::runtime::dns::capture::{
        CaptureDnsContext, CaptureDnsRegistration, a_record_answer,
    };
    use tokio::net::UdpSocket;

    /// A registered helper-TUN DNS view whose only upstream is a loopback
    /// server answering every query with one A record.
    pub struct CaptureEndpointFixture {
        runtime: tokio::runtime::Runtime,
        _registration: CaptureDnsRegistration,
    }

    impl CaptureEndpointFixture {
        pub fn start() -> Self {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build endpoint DNS benchmark runtime");
            let server = runtime
                .block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("bind benchmark DNS server");
            let port = server.local_addr().expect("benchmark DNS address").port();
            runtime.spawn(async move {
                let mut query = [0_u8; 512];
                while let Ok((length, peer)) = server.recv_from(&mut query).await {
                    if length >= 12 {
                        let response = a_record_answer(&query[..length], 300);
                        let _ = server.send_to(&response, peer).await;
                    }
                }
            });
            let snapshot = format!("resolver #1\n nameserver[0] : 127.0.0.1\n port : {port}\n");
            let loopback = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let context = CaptureDnsContext::new_bench(&snapshot, loopback);
            let registration = CaptureDnsRegistration::register(Arc::new(context))
                .expect("register benchmark DNS view");
            Self {
                runtime,
                _registration: registration,
            }
        }

        /// Resolve a proxy endpoint the way a connector's dial does.
        pub fn resolve(&self) -> usize {
            self.runtime.block_on(async {
                resolve_addresses(
                    "proxy.bench.test",
                    443,
                    DialOptions {
                        read_etc_hosts: false,
                        ..Default::default()
                    },
                )
                .await
                .expect("resolve benchmark endpoint")
                .len()
            })
        }
    }
}
