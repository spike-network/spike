//! DNS resolution: UDP, persistent TCP, DoH, DoH3, DoT, DoQ, policies, optional hijack listener.
//!
//! Resolve order:
//! 1. Literal IP
//! 2. `[Host]` static A/AAAA
//! 3. `/etc/hosts` when enabled
//! 4. Per-domain `server:` from `[Host]`
//! 5. System resolver for simple hostnames and `.local`
//! 6. Encrypted DNS (DoH / DoH3 / DoT / DoQ) when configured
//! 7. Plain `dns-server=` UDP (only when encrypted DNS is not configured)
//! 8. System resolver (only when encrypted DNS is not configured)
//!
//! `always-real-ip`: hosts that must never use fake-IP answers (hijack path).
//! `hijack-dns`: serve UDP/TCP DNS and intercept matching captured flows.

#[cfg(any(target_os = "android", test))]
#[path = "system/android_wire.rs"]
mod android_wire;
#[path = "core/answer.rs"]
mod answer;
#[path = "core/cache.rs"]
mod cache;
#[path = "network/capture.rs"]
mod capture;
#[path = "core/config.rs"]
mod config;
#[path = "network/connector_context/mod.rs"]
mod connector_context;
pub(crate) use connector_context::child_lifecycle;
#[path = "network/dial.rs"]
mod dial;
#[path = "network/direct_http.rs"]
mod direct_http;
#[path = "system/editor_tasks.rs"]
mod editor_tasks;
#[path = "core/endpoint_cache.rs"]
mod endpoint_cache;
#[path = "network/hijack.rs"]
mod hijack;
#[cfg(test)]
#[path = "system/network_settings_tests.rs"]
mod network_settings_tests;
mod resolver;
#[path = "system/system_snapshot/mod.rs"]
mod system_snapshot;
#[cfg(any(windows, test))]
#[path = "system/system_wire.rs"]
mod system_wire;
#[path = "network/tproxy_socket.rs"]
pub(crate) mod tproxy_socket;
#[path = "network/transports.rs"]
mod transports;

#[cfg(target_os = "android")]
pub use android_wire::{AndroidSystemNetwork, set_android_system_network};
pub(crate) use answer::*;
pub(crate) use capture::{CaptureDnsContext, CaptureDnsRegistration};
use connector_context::clear_interface_endpoints;
pub(crate) use connector_context::{
    ConnectorDnsContext, active_capture_dns, endpoint_addresses_on_interface,
    inherit as inherit_connector_dns, resolve_system_on_interface,
};
pub(crate) use editor_tasks::ConnectorExecutor;
pub(crate) use editor_tasks::spawn as spawn_connector_task;
#[cfg(any(feature = "scripting", test, feature = "test-support"))]
pub use editor_tasks::spawn_blocking as spawn_connector_blocking;
pub use editor_tasks::spawn_in as spawn_connector_task_in;
pub(crate) use hijack::*;
pub use hijack::{HijackServers, spawn_hijack_servers};
pub(crate) use transports::*;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use cache::bench as cache_bench;
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use dial::bench as endpoint_bench;

use cache::*;
#[cfg(test)]
pub(crate) use config::parse_encrypted_list;
use config::*;
pub use config::{DnsConfig, DnsFallbackUpstream, EncryptedUpstream, inspect_host_mapping};
pub(crate) use config::{DnsHijackRule, has_wildcard_hijack_binds};
pub(crate) use dial::{PhysicalTcpStream, resolve_addresses, tcp_connect_with_addresses};
pub use dial::{ResolvedAddresses, tcp_connect};
pub(crate) use resolver::{DnsOutboundHooks, DnsScriptResult, SessionHostItem};
pub use resolver::{DnsResolver, EditorPhysicalEngine, EditorPhysicalNetwork};
pub use transports::LocalProxyTarget;

pub(crate) struct DnsUpstreamProbe {
    pub server: String,
    pub delay_us: Option<u64>,
    pub error: Option<String>,
}

#[cfg(not(target_os = "macos"))]
use self::tproxy_socket::TproxyUdpReplyPool;
#[cfg(target_os = "linux")]
use self::tproxy_socket::{recv_tproxy_udp, send_udp_reply_from, set_bool_socket_option};
use crate::profile::{
    Entry, ExpandOptions, GeoSiteDatabase, Profile, Severity, expand_set_reference,
    host_set_reference,
};
use crate::runtime::DEFAULT_UDP_SESSION_IDLE_TIMEOUT;
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::general::{GeneralSettings, HostList};
use crate::runtime::network::RequestMeta;
use crate::runtime::state::{FakeIpStore, PersistedFakeIpLease};
use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::Request;
#[cfg(test)]
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use socket2::{Domain, Protocol, Socket, Type};
use spike_control_types::{ControlDnsStep, ControlVirtualIpEntry};
use spike_quic::quinn_datagram::PolicyUdpSocket;
use spike_quic::session::SessionCache;
use spike_transport::{AnyStream, DialOptions};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
// Cache lifetimes, flight deadlines, and step timings use the runtime clock.
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use tokio::net::TcpStream;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::time::Instant;
use tracing::{Instrument, debug, info, warn};

const DEFAULT_TTL: Duration = Duration::from_secs(300);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_FAMILY_RESPONSE_GRACE: Duration = Duration::from_millis(500);
const MAX_DNS_CACHE_ENTRIES: usize = 4096;
const MAX_FAKE_IP_ENTRIES: usize = 65_536;
const MAX_REAL_IP_MAPPINGS: usize = 8192;
const FAKE_IP_LEASE: Duration = Duration::from_secs(60 * 60);
const REAL_IP_MAPPING_TTL: Duration = Duration::from_secs(60);
const LEGACY_FAKE_IP_RANGE_START: u32 = 0xC6_12_00_02; // 198.18.0.2
const FAKE_IP_RANGE_START: u32 = 0xC6_12_01_01; // 198.18.1.1
const FAKE_IPV6_RANGE_START: u128 = 0xfd00_6152_0000_0000_0000_0000_0000_0002;
const FAKE_IPV6_RANGE_END: u128 = 0xfd00_6152_0000_0000_0000_0000_ffff_ffff;
const FAKE_IP_RANGE_END: u32 = 0xC6_13_FF_FE; // 198.19.255.254
pub(crate) const MAX_HIJACK_INFLIGHT: usize = 256;
const MAX_DNS_MESSAGE_SIZE: usize = u16::MAX as usize;
const MAX_UDP_DNS_PAYLOAD: usize = 4096;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
static NEXT_DNS_RESOLVER_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one resolver instance and the current lifetime of its real-IP
/// cache. Consumers with auxiliary negative caches use this token so a flush
/// or runtime reload invalidates their entries immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsCacheToken {
    resolver_id: u64,
    epoch: u64,
}

pub struct DnsQueryDiagnostic {
    pub name: String,
    pub source: String,
    pub cached: bool,
    pub elapsed_ms: u64,
    pub cache_ttl_secs: Option<u64>,
    pub server: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub steps: Vec<ControlDnsStep>,
}

#[derive(Clone)]
pub(crate) struct DnsCacheDumpEntry {
    pub domain: String,
    pub address: Vec<String>,
    pub expires_in: u64,
    pub server: Option<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct DnsRecordDumpEntry {
    pub kind: &'static str,
    pub domain: String,
    pub value: Vec<String>,
    pub server: Option<String>,
    pub interface: Option<String>,
    pub comment: Option<String>,
    pub expires: Option<u64>,
}

pub(crate) struct DnsFlushResult {
    pub cache_entries_removed: usize,
    pub fake_ip_entries_removed: usize,
    pub real_ip_mappings_removed: usize,
}

pub(crate) struct DnsMetricsSnapshot {
    pub cache_entries: usize,
    pub stale_cache_entries: usize,
    pub refreshing_entries: usize,
    pub refresh_successes_total: u64,
    pub refresh_failures_total: u64,
    pub fake_ip_entries: usize,
    pub real_ip_mappings: usize,
}

pub(crate) struct TransparentDnsTarget {
    pub host: String,
    pub ip: Option<IpAddr>,
}

const MAX_DISTINCT_UPSTREAM_FLIGHTS: usize = 256;

const DEFAULT_CLIENT_TTL: Duration = Duration::from_secs(60);

struct RealResolution {
    ips: Vec<IpAddr>,
    expires_at: Option<Instant>,
    source: &'static str,
    server: Option<String>,
    cached: bool,
    upstream_failed: bool,
    nxdomain: bool,
    steps: Vec<ControlDnsStep>,
}

struct ClientAddressResolution {
    ips: Vec<IpAddr>,
    expires_at: Option<Instant>,
    fake: bool,
    upstream_failed: bool,
    nxdomain: bool,
}

/// Where the upstream ladder takes per-domain servers from.
#[derive(Clone, Copy)]
enum UpstreamRoute<'a> {
    /// Match the query name against `[Host]`.
    HostMapping,
    /// An alias target without its own servers: global upstreams only.
    Global,
    /// An alias target with the servers named by its `[Host]` item.
    Resolvers(&'a [HostResolverEndpoint]),
}

enum HostLookup<'a> {
    None {
        name: String,
    },
    /// A domain-valued `[Host]` item: `name` is the target, resolved by the
    /// item's `resolvers` or the upstream ladder without another `[Host]` match.
    Alias {
        name: String,
        resolvers: Option<&'a [HostResolverEndpoint]>,
    },
    Addresses {
        name: String,
        addresses: &'a [IpAddr],
    },
    Resolvers {
        name: String,
        resolvers: &'a [HostResolverEndpoint],
    },
    Script {
        name: String,
        script: String,
    },
    Invalid,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AddressAnswer {
    pub(crate) ips: Vec<IpAddr>,
    pub(crate) ttl: Option<Duration>,
    pub(crate) server: Option<String>,
    pub(crate) nxdomain: bool,
}

/// Result of one Host action and upstream-ladder run, shared with concurrent same-name
/// queries through singleflight.
struct UpstreamOutcome {
    ips: Vec<IpAddr>,
    expires_at: Option<Instant>,
    source: &'static str,
    server: Option<String>,
    failed: bool,
    nxdomain: bool,
    steps: Vec<ControlDnsStep>,
}

type InflightSlot = tokio::sync::watch::Receiver<Option<Arc<UpstreamOutcome>>>;

/// One in-flight singleflight slot plus the id of the flight that created
/// it, so cleanups can tell a stale entry from one a newer leader replaced.
struct InflightEntry {
    slot: InflightSlot,
    id: u64,
}

/// Removes a singleflight entry on drop, covering leader cancellation: if
/// the leading future is dropped mid-chain the sender dies, waiters fall
/// back to local resolution, and this guard clears the stale entry so later
/// queries can start a fresh flight. The removal is conditional on the flight
/// id still matching: a successor leader may have already replaced the entry.
struct InflightCleanup {
    inflight: Arc<tokio::sync::Mutex<HashMap<String, InflightEntry>>>,
    host: String,
    id: u64,
}

/// Refreshes expired positive entries without making the first stale caller
/// wait. The set is bounded by the DNS cache and is cleared on completion.
struct RefreshCleanup {
    refreshing: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    host: String,
}

#[cfg(test)]
mod tests;
#[cfg(all(test, unix, feature = "scripting"))]
pub(crate) use tests::a_response_with_ttl;

#[cfg(test)]
#[path = "core/ttl_tests.rs"]
mod ttl_tests;
