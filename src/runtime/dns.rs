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

use crate::profile::{
    Entry, ExpandOptions, Profile, Severity, expand_set_reference, host_set_reference,
};
use crate::runtime::DEFAULT_UDP_SESSION_IDLE_TIMEOUT;
#[cfg(target_os = "linux")]
use crate::runtime::capture::tproxy::{
    recv_tproxy_udp, send_tproxy_udp_reply, send_udp_reply_from, set_bool_socket_option,
};
use crate::runtime::control::client::ControlDnsStep;
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::general::{GeneralSettings, HostList};
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::outbound::quic_session::SessionCache;
use crate::runtime::outbound::quinn_datagram::PolicyUdpSocket;
use crate::runtime::outbound::{DialOptions, ResolvedAddresses, tcp_connect_with_addresses};
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::state::{FakeIpStore, PersistedFakeIpLease};
use crate::runtime::stream::AnyStream;
use crate::runtime::udp_relay::open_policy_datagram;
use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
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
const MAX_HOST_ALIAS_DEPTH: usize = 16;
static NEXT_DNS_RESOLVER_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one resolver instance and the current lifetime of its real-IP
/// cache. Consumers with auxiliary negative caches use this token so a flush
/// or runtime reload invalidates their entries immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsCacheToken {
    resolver_id: u64,
    epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DnsHijackRule {
    Any { port: u16 },
    Exact(SocketAddr),
}

impl DnsHijackRule {
    fn matches(self, destination: SocketAddr) -> bool {
        match self {
            Self::Any { port } => destination.port() == port,
            Self::Exact(address) => address == destination,
        }
    }
}

struct HijackConfig {
    binds: Vec<SocketAddr>,
    rules: Vec<DnsHijackRule>,
}

/// Dedicated DNS upstream endpoint. `Tcp` is intentionally unencrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptedUpstream {
    /// Traditional DNS over a persistent RFC 1035 TCP connection.
    Tcp { host: String, port: u16 },
    /// RFC 8484 POST `application/dns-message`
    Doh { url: String },
    /// RFC 8484 DNS messages over RFC 9114 HTTP/3
    Doh3 { url: String },
    /// DNS-over-TLS on port 853 (default)
    Dot { addr: SocketAddr, sni: String },
    /// RFC 9250 DNS-over-QUIC on UDP port 853 (default)
    Doq { host: String, port: u16 },
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub servers: Vec<SocketAddr>,
    /// Plain UDP/TCP endpoints used only when the normal non-encrypted chain
    /// returned no addresses.
    pub failed_servers: Vec<DnsFallbackUpstream>,
    pub encrypted: Vec<EncryptedUpstream>,
    /// The profile explicitly enabled a dedicated upstream, even if every
    /// configured endpoint was invalid and therefore could not be parsed.
    pub encrypted_configured: bool,
    /// The system resolver participates only when `dns-server` is absent or
    /// explicitly contains the `system` entry.
    pub use_system_resolvers: bool,
    pub skip_cert_verify: bool,
    pub allow_svcb: bool,
    /// When true, encrypted DNS endpoint connections follow rules and policy selection.
    pub follow_outbound: bool,
    pub read_etc_hosts: bool,
    pub ipv6: bool,
    pub static_hosts: HashMap<String, Vec<IpAddr>>,
    /// Legacy exact-domain projection of plain `[Host] server:…` endpoints.
    /// Ordered runtime matching uses `host_mappings`.
    pub domain_servers: HashMap<String, Vec<SocketAddr>>,
    pub(crate) host_mappings: Vec<HostMapping>,
    /// Domains that must receive real IPs (never fake-ip).
    pub always_real_ip: HostList,
    /// Enable fake-IP answers on hijack for domains not in always_real_ip.
    pub fake_ip_enabled: bool,
    /// Bind addresses for hijack-dns (empty = disabled).
    pub hijack_binds: Vec<SocketAddr>,
    /// Captured destinations answered by the in-process resolver.
    pub(crate) hijack_rules: Vec<DnsHijackRule>,
    pub(crate) reject_tracker: Arc<crate::runtime::reject::RejectTracker>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            failed_servers: Vec::new(),
            encrypted: Vec::new(),
            encrypted_configured: false,
            use_system_resolvers: true,
            skip_cert_verify: false,
            allow_svcb: false,
            follow_outbound: false,
            read_etc_hosts: true,
            ipv6: false,
            static_hosts: HashMap::new(),
            domain_servers: HashMap::new(),
            host_mappings: Vec::new(),
            always_real_ip: HostList::default(),
            fake_ip_enabled: false,
            hijack_binds: Vec::new(),
            hijack_rules: Vec::new(),
            reject_tracker: Arc::new(crate::runtime::reject::RejectTracker::default()),
        }
    }
}

impl DnsConfig {
    /// Build from profile + general settings.
    pub fn from_general(profile: &Profile, general: &GeneralSettings) -> Self {
        let host = parse_host_section(profile);
        let hijack = parse_hijack_config(general.hijack_dns.as_deref());
        let (servers, mut dedicated, dedicated_configured, use_system_resolvers) =
            parse_dns_server_list(general.dns_server.as_deref(), general.ipv6);
        let failed_servers = parse_dns_fallback_list(general.dns_failed_server.as_deref());
        let encrypted_configured = dedicated_configured
            || general
                .encrypted_dns_server
                .as_deref()
                .is_some_and(encrypted_dns_is_explicitly_enabled);
        dedicated.extend(parse_encrypted_list(
            general.encrypted_dns_server.as_deref(),
        ));
        // A global always-real-ip list is the profile-compatible redir-host mode.
        let fake_ip_enabled = !hijack.rules.is_empty() && !general.always_real_ip.covers_all();
        Self {
            read_etc_hosts: general.read_etc_hosts,
            ipv6: general.ipv6,
            skip_cert_verify: general.encrypted_dns_skip_cert_verify,
            allow_svcb: general.allow_dns_svcb,
            follow_outbound: general.encrypted_dns_follow_outbound_mode,
            always_real_ip: general.always_real_ip.clone(),
            servers,
            failed_servers,
            encrypted: dedicated,
            encrypted_configured,
            use_system_resolvers,
            static_hosts: host.static_hosts,
            domain_servers: host.domain_servers,
            host_mappings: host.mappings,
            hijack_binds: hijack.binds,
            hijack_rules: hijack.rules,
            fake_ip_enabled,
            reject_tracker: Arc::clone(&general.reject_tracker),
        }
    }

    pub(crate) fn with_host_set_mappings(
        mut self,
        profile: &Profile,
        base_dir: std::path::PathBuf,
        remote_texts: &HashMap<String, String>,
    ) -> Result<Self> {
        let mappings = expand_host_set_mappings(profile, base_dir, remote_texts)?;
        self.host_mappings = mappings;
        Ok(self)
    }

    pub fn enhanced_mode(&self) -> &'static str {
        if self.hijack_rules.is_empty() {
            "disabled"
        } else if self.fake_ip_enabled {
            "fake-ip"
        } else {
            "redir-host"
        }
    }

    /// Backward-compatible helper used by unit tests.
    #[allow(dead_code)] // test-only constructor
    pub fn from_profile(
        profile: &Profile,
        read_etc_hosts: bool,
        ipv6: bool,
        dns_server: Option<&str>,
    ) -> Self {
        let g = GeneralSettings {
            read_etc_hosts,
            ipv6,
            dns_server: dns_server.map(|s| s.to_string()),
            ..Default::default()
        };
        Self::from_general(profile, &g)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFallbackUpstream {
    Udp(SocketAddr),
    Tcp { host: String, port: u16 },
}

fn encrypted_dns_is_explicitly_enabled(raw: &str) -> bool {
    let raw = raw.trim();
    !raw.is_empty() && !raw.eq_ignore_ascii_case("off")
}

fn parse_dns_server_list(
    raw: Option<&str>,
    ipv6: bool,
) -> (Vec<SocketAddr>, Vec<EncryptedUpstream>, bool, bool) {
    let mut plain = Vec::new();
    let mut dedicated = Vec::new();
    let mut dedicated_configured = false;
    let mut use_system_resolvers = raw.is_none();
    let Some(raw) = raw else {
        return (plain, dedicated, dedicated_configured, use_system_resolvers);
    };
    for part in raw.split(',') {
        let endpoint = part.trim();
        if endpoint.is_empty() {
            continue;
        }
        if endpoint.eq_ignore_ascii_case("system") {
            use_system_resolvers = true;
            continue;
        }
        let scheme = endpoint
            .split_once("://")
            .map(|(scheme, _)| scheme.to_ascii_lowercase());
        if scheme.as_deref().is_some_and(|scheme| {
            matches!(scheme, "tcp" | "http" | "https" | "h3" | "tls" | "quic")
        }) {
            dedicated_configured = true;
            dedicated.extend(parse_encrypted_list(Some(endpoint)));
            continue;
        }
        let host = endpoint.split('%').next().unwrap_or(endpoint);
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ipv6 || ip.is_ipv4() {
                plain.push(SocketAddr::new(ip, 53));
            }
        } else if let Ok(address) = host.parse::<SocketAddr>()
            && (ipv6 || address.is_ipv4())
        {
            plain.push(address);
        }
    }
    plain.sort();
    plain.dedup();
    (plain, dedicated, dedicated_configured, use_system_resolvers)
}

fn parse_dns_fallback_list(raw: Option<&str>) -> Vec<DnsFallbackUpstream> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(',')
        .filter_map(|part| {
            let endpoint = part.trim();
            if endpoint.is_empty() || endpoint.eq_ignore_ascii_case("system") {
                return None;
            }
            if endpoint.to_ascii_lowercase().starts_with("tcp://") {
                return match parse_tcp_dns_endpoint(endpoint) {
                    Some(EncryptedUpstream::Tcp { host, port }) => {
                        Some(DnsFallbackUpstream::Tcp { host, port })
                    }
                    _ => None,
                };
            }
            let host = endpoint.split('%').next().unwrap_or(endpoint);
            if let Ok(ip) = host.parse::<IpAddr>() {
                Some(DnsFallbackUpstream::Udp(SocketAddr::new(ip, 53)))
            } else if let Ok(address) = host.parse::<SocketAddr>() {
                Some(DnsFallbackUpstream::Udp(address))
            } else {
                warn!(
                    endpoint = %redact_dns_endpoint(endpoint),
                    "dns: invalid failed-server endpoint ignored"
                );
                None
            }
        })
        .collect()
}

fn parse_tcp_dns_endpoint(endpoint: &str) -> Option<EncryptedUpstream> {
    match reqwest::Url::parse(endpoint) {
        Ok(url)
            if url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && matches!(url.path(), "" | "/")
                && url.query().is_none()
                && url.fragment().is_none() =>
        {
            Some(EncryptedUpstream::Tcp {
                host: normalize_name(url.host_str().unwrap()),
                port: url.port().unwrap_or(53),
            })
        }
        Ok(_) | Err(_) => {
            warn!(
                endpoint = %redact_dns_endpoint(endpoint),
                "dns: invalid TCP endpoint ignored"
            );
            None
        }
    }
}

fn redact_dns_endpoint(endpoint: &str) -> String {
    crate::runtime::provider::remote_cache::redact_remote_url(endpoint)
}

/// Parse `encrypted-dns-server` / `doh-server` list.
///
/// Accepts:
/// - `tcp://dns.example:53`
/// - `https://cloudflare-dns.com/dns-query`
/// - `h3://dns.example/dns-query`
/// - `tls://1.1.1.1` / `tls://dns.google:853`
/// - `quic://dns.example:853`
/// - bare `https://…` comma-separated
pub fn parse_encrypted_list(raw: Option<&str>) -> Vec<EncryptedUpstream> {
    let mut out = Vec::new();
    let Some(raw) = raw else {
        return out;
    };
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("tcp://") {
            if let Some(upstream) = parse_tcp_dns_endpoint(t) {
                out.push(upstream);
            }
        } else if lower.starts_with("https://") || lower.starts_with("http://") {
            match reqwest::Url::parse(t) {
                Ok(url)
                    if url.host_str().is_some()
                        && !url.path().is_empty()
                        && url.fragment().is_none() =>
                {
                    out.push(EncryptedUpstream::Doh { url: t.to_string() });
                }
                Ok(_) | Err(_) => {
                    warn!(endpoint = %redact_dns_endpoint(t), "dns: invalid DoH endpoint ignored");
                }
            }
        } else if lower.starts_with("h3://") {
            match reqwest::Url::parse(t) {
                Ok(url)
                    if url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none() =>
                {
                    out.push(EncryptedUpstream::Doh3 { url: t.to_string() });
                }
                Ok(_) | Err(_) => {
                    warn!(endpoint = %redact_dns_endpoint(t), "dns: invalid DoH3 endpoint ignored");
                }
            }
        } else if lower.starts_with("tls://") {
            match reqwest::Url::parse(t) {
                Ok(url)
                    if url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && matches!(url.path(), "" | "/")
                        && url.query().is_none()
                        && url.fragment().is_none() =>
                {
                    let host = normalize_name(url.host_str().unwrap());
                    let port = url.port().unwrap_or(853);
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        out.push(EncryptedUpstream::Dot {
                            addr: SocketAddr::new(ip, port),
                            sni: host,
                        });
                    } else if validate_query_name(&host).is_ok() {
                        out.push(EncryptedUpstream::Dot {
                            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                            sni: host,
                        });
                    } else {
                        warn!(endpoint = %redact_dns_endpoint(t), "dns: invalid DoT endpoint ignored");
                    }
                }
                Ok(_) | Err(_) => {
                    warn!(endpoint = %redact_dns_endpoint(t), "dns: invalid DoT endpoint ignored");
                }
            }
        } else if lower.starts_with("quic://") {
            match reqwest::Url::parse(t) {
                Ok(url)
                    if url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && matches!(url.path(), "" | "/")
                        && url.query().is_none()
                        && url.fragment().is_none() =>
                {
                    out.push(EncryptedUpstream::Doq {
                        host: normalize_name(url.host_str().unwrap()),
                        port: url.port().unwrap_or(853),
                    });
                }
                Ok(_) | Err(_) => {
                    warn!(endpoint = %redact_dns_endpoint(t), "dns: invalid DoQ endpoint ignored");
                }
            }
        } else {
            // bare host: try as DoT IP
            if let Ok(ip) = t.parse::<IpAddr>() {
                out.push(EncryptedUpstream::Dot {
                    addr: SocketAddr::new(ip, 853),
                    sni: t.to_string(),
                });
            }
        }
    }
    out
}

fn parse_hijack_config(raw: Option<&str>) -> HijackConfig {
    let mut config = HijackConfig {
        binds: Vec::new(),
        rules: Vec::new(),
    };
    let Some(raw) = raw else {
        return config;
    };
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("false") || t == "0" {
        return config;
    }
    if t.eq_ignore_ascii_case("true") || t == "1" || t.eq_ignore_ascii_case("on") {
        add_hijack_entry(
            &mut config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
            DnsHijackRule::Any { port: 53 },
        );
        return config;
    }
    for part in t.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p == "*" {
            add_hijack_entry(
                &mut config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
                DnsHijackRule::Any { port: 53 },
            );
        } else if let Some(port) = p.strip_prefix("*:").and_then(|port| port.parse().ok()) {
            add_hijack_entry(
                &mut config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                DnsHijackRule::Any { port },
            );
        } else if let Ok(address) = p.parse::<SocketAddr>() {
            let rule = if address.ip().is_unspecified() {
                DnsHijackRule::Any {
                    port: address.port(),
                }
            } else {
                DnsHijackRule::Exact(address)
            };
            add_hijack_entry(&mut config, address, rule);
        } else if let Ok(ip) = p.parse::<IpAddr>() {
            let address = SocketAddr::new(ip, 53);
            let rule = if ip.is_unspecified() {
                DnsHijackRule::Any { port: 53 }
            } else {
                DnsHijackRule::Exact(address)
            };
            add_hijack_entry(&mut config, address, rule);
        } else if let Ok(port) = p.parse::<u16>() {
            add_hijack_entry(
                &mut config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                DnsHijackRule::Any { port },
            );
        }
    }
    config
}

pub(crate) fn has_wildcard_hijack_binds(raw: Option<&str>, port: u16, ipv6_enabled: bool) -> bool {
    let config = parse_hijack_config(raw);
    let ipv4 = config
        .binds
        .iter()
        .any(|bind| bind.is_ipv4() && bind.ip().is_unspecified() && bind.port() == port);
    let ipv6 = config
        .binds
        .iter()
        .any(|bind| bind.is_ipv6() && bind.ip().is_unspecified() && bind.port() == port);
    ipv4 && (!ipv6_enabled || ipv6)
}

fn add_hijack_entry(config: &mut HijackConfig, bind: SocketAddr, rule: DnsHijackRule) {
    if !config.binds.contains(&bind) {
        config.binds.push(bind);
    }
    if !config.rules.contains(&rule) {
        config.rules.push(rule);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostMapping {
    pattern: String,
    matcher: DomainWildcardPattern,
    action: HostMappingAction,
    resolver_parent_suffix: bool,
}

impl HostMapping {
    fn new(pattern: String, action: HostMappingAction, resolver_parent_suffix: bool) -> Self {
        let matcher = DomainWildcardPattern::new(&pattern);
        Self {
            pattern,
            matcher,
            action,
            resolver_parent_suffix,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostMappingAction {
    Addresses(Vec<IpAddr>),
    Alias(String),
    Resolvers(Vec<HostResolverEndpoint>),
    Script(String),
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostResolverEndpoint {
    Plain(SocketAddr),
    Encrypted(EncryptedUpstream),
    System,
    ForceSystem,
}

struct ParsedHostSection {
    static_hosts: HashMap<String, Vec<IpAddr>>,
    domain_servers: HashMap<String, Vec<SocketAddr>>,
    mappings: Vec<HostMapping>,
}

#[derive(Debug, Clone)]
struct HostSetBinding {
    set_type: &'static str,
    reference: String,
    action: HostMappingAction,
    line: usize,
    file: Option<std::path::PathBuf>,
    insert_at: usize,
}

fn parse_host_section(profile: &Profile) -> ParsedHostSection {
    let mut parsed = ParsedHostSection {
        static_hosts: HashMap::new(),
        domain_servers: HashMap::new(),
        mappings: Vec::new(),
    };
    for section in profile
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Host"))
    {
        for entry in &section.entries {
            let (name, body) = match entry {
                Entry::Named { name, body, .. } => (name.as_str(), body.as_str()),
                Entry::KeyValue { key, value, .. } => (key.as_str(), value.as_str()),
                _ => continue,
            };
            let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || host_set_reference(&host).is_some() {
                continue;
            }
            let body = body.trim();
            let bl = body.to_ascii_lowercase();
            if let Some(rest) = bl.strip_prefix("script:") {
                let name = body
                    .split_once(':')
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or(rest);
                if name.is_empty() {
                    parsed
                        .mappings
                        .push(HostMapping::new(host, HostMappingAction::Invalid, false));
                } else {
                    parsed.mappings.push(HostMapping::new(
                        host,
                        HostMappingAction::Script(name.to_string()),
                        false,
                    ));
                }
                continue;
            }
            if let Some(rest) = bl.strip_prefix("server:") {
                let rest_orig = body.split_once(':').map(|(_, r)| r.trim()).unwrap_or(rest);
                if let Some(resolvers) = parse_host_resolvers(rest_orig) {
                    if !host.contains(['*', '?', '[']) {
                        let plain = resolvers
                            .iter()
                            .map(|resolver| match resolver {
                                HostResolverEndpoint::Plain(server) => Some(*server),
                                _ => None,
                            })
                            .collect::<Option<Vec<_>>>();
                        if let Some(servers) = plain {
                            parsed.domain_servers.insert(host.clone(), servers);
                        }
                    }
                    parsed.mappings.push(HostMapping::new(
                        host,
                        HostMappingAction::Resolvers(resolvers),
                        true,
                    ));
                } else {
                    parsed
                        .mappings
                        .push(HostMapping::new(host, HostMappingAction::Invalid, false));
                }
                continue;
            }
            let tokens = body
                .split(',')
                .flat_map(str::split_whitespace)
                .collect::<Vec<_>>();
            let ips = tokens
                .iter()
                .map(|part| part.parse::<IpAddr>())
                .collect::<Result<Vec<_>, _>>();
            if let Ok(ips) = ips
                && !ips.is_empty()
            {
                if !host.contains(['*', '?', '[']) {
                    parsed.static_hosts.insert(host.clone(), ips.clone());
                }
                parsed.mappings.push(HostMapping::new(
                    host,
                    HostMappingAction::Addresses(ips),
                    false,
                ));
            } else {
                let action = validate_query_name(body)
                    .ok()
                    .filter(|alias| alias.parse::<IpAddr>().is_err())
                    .map_or(HostMappingAction::Invalid, HostMappingAction::Alias);
                parsed.mappings.push(HostMapping::new(host, action, false));
            }
        }
    }
    parsed
}

fn parse_host_action(body: &str) -> HostMappingAction {
    let body = body.trim();
    let lower = body.to_ascii_lowercase();
    if let Some(name) = lower.strip_prefix("script:") {
        let name = body
            .split_once(':')
            .map(|(_, rest)| rest.trim())
            .unwrap_or(name)
            .to_string();
        return if name.is_empty() {
            HostMappingAction::Invalid
        } else {
            HostMappingAction::Script(name)
        };
    }
    if lower.starts_with("server:") {
        let endpoints = body
            .split_once(':')
            .map(|(_, rest)| rest.trim())
            .unwrap_or("");
        return parse_host_resolvers(endpoints)
            .map_or(HostMappingAction::Invalid, HostMappingAction::Resolvers);
    }
    let tokens = body
        .split(',')
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>();
    let ips = tokens
        .iter()
        .map(|part| part.parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>();
    if let Ok(ips) = ips
        && !ips.is_empty()
    {
        return HostMappingAction::Addresses(ips);
    }
    validate_query_name(body)
        .ok()
        .filter(|alias| alias.parse::<IpAddr>().is_err())
        .map_or(HostMappingAction::Invalid, HostMappingAction::Alias)
}

fn collect_host_set_bindings(profile: &Profile) -> Vec<HostSetBinding> {
    let mut bindings = Vec::new();
    let mut direct_mappings = 0;
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let (name, body, line, file) = match entry {
                Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } => (name.as_str(), body.as_str(), *line, file.clone()),
                Entry::KeyValue {
                    key,
                    value,
                    line,
                    file,
                    ..
                } => (key.as_str(), value.as_str(), *line, file.clone()),
                _ => continue,
            };
            if name.trim().trim_end_matches('.').is_empty() {
                continue;
            }
            let Some((set_type, reference)) = host_set_reference(name) else {
                direct_mappings += 1;
                continue;
            };
            bindings.push(HostSetBinding {
                set_type,
                reference: reference.to_string(),
                action: parse_host_action(body),
                line,
                file,
                insert_at: direct_mappings,
            });
        }
    }
    bindings
}

fn expand_host_set_mappings(
    profile: &Profile,
    base_dir: std::path::PathBuf,
    remote_texts: &HashMap<String, String>,
) -> Result<Vec<HostMapping>> {
    let options = ExpandOptions {
        base_dir,
        expand_local: true,
        max_depth: 16,
        remote_texts: remote_texts.clone(),
    };
    let mut expanded_bindings = Vec::new();
    for binding in collect_host_set_bindings(profile) {
        if binding.reference.is_empty()
            || !matches!(
                binding.action,
                HostMappingAction::Addresses(_) | HostMappingAction::Resolvers(_)
            )
        {
            bail!("invalid [Host] {} binding", binding.set_type);
        }
        let report = expand_set_reference(
            profile,
            binding.set_type,
            &binding.reference,
            binding.line,
            binding.file.as_deref(),
            &options,
        );
        let safe_reference =
            if crate::runtime::provider::remote_cache::looks_like_url(&binding.reference) {
                crate::runtime::provider::remote_cache::redact_remote_url(&binding.reference)
            } else {
                binding.reference.clone()
            };
        let errors = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| {
                diagnostic
                    .message
                    .replace(&binding.reference, &safe_reference)
            })
            .collect::<Vec<_>>();
        if !errors.is_empty() {
            bail!(
                "[Host] {} expansion failed: {}",
                binding.set_type,
                errors.join("; ")
            );
        }
        if report
            .remote_refs
            .iter()
            .any(|reference| !remote_texts.contains_key(reference))
        {
            bail!("[Host] {} remote source is unavailable", binding.set_type);
        }
        let mut set_mappings = Vec::new();
        for expanded in report.rules {
            let Some(value) = expanded.rule.value else {
                continue;
            };
            let patterns = match expanded.rule.rtype.to_ascii_uppercase().as_str() {
                "DOMAIN" => vec![normalize_name(&value)],
                "DOMAIN-SUFFIX" => {
                    let suffix = normalize_name(&value);
                    vec![suffix.clone(), format!("*.{suffix}")]
                }
                "DOMAIN-KEYWORD" => vec![format!("*{}*", normalize_name(&value))],
                "DOMAIN-WILDCARD" => vec![normalize_name(&value)],
                // Host matching happens before address resolution. Ignore every
                // address-, process-, and request-context-dependent child rule.
                _ => continue,
            };
            for pattern in patterns {
                if !pattern.is_empty() {
                    set_mappings.push(HostMapping::new(pattern, binding.action.clone(), false));
                }
            }
        }
        expanded_bindings.push((binding.insert_at, set_mappings));
    }

    let direct_mappings = parse_host_section(profile).mappings;
    let mut mappings = Vec::new();
    let mut bindings = expanded_bindings.into_iter().peekable();
    for index in 0..=direct_mappings.len() {
        while bindings
            .peek()
            .is_some_and(|(insert_at, _)| *insert_at == index)
        {
            let (_, set_mappings) = bindings.next().expect("peeked host set binding");
            mappings.extend(set_mappings);
        }
        if let Some(mapping) = direct_mappings.get(index) {
            mappings.push(mapping.clone());
        }
    }
    Ok(mappings)
}

fn parse_host_resolvers(raw: &str) -> Option<Vec<HostResolverEndpoint>> {
    let mut resolvers = Vec::new();
    for endpoint in raw.split(',').map(str::trim) {
        if endpoint.is_empty() {
            return None;
        }
        if endpoint.eq_ignore_ascii_case("system") || endpoint.eq_ignore_ascii_case("syslib") {
            resolvers.push(HostResolverEndpoint::System);
            continue;
        }
        if endpoint.eq_ignore_ascii_case("force-syslib") {
            resolvers.push(HostResolverEndpoint::ForceSystem);
            continue;
        }
        if let Some(server) = parse_plain_dns_endpoint(endpoint) {
            resolvers.push(HostResolverEndpoint::Plain(server));
            continue;
        }
        let lower = endpoint.to_ascii_lowercase();
        if matches!(
            lower.split_once(':').map(|(scheme, _)| scheme),
            Some("tcp" | "http" | "https" | "h3" | "tls" | "quic")
        ) {
            let mut encrypted = parse_encrypted_list(Some(endpoint));
            if encrypted.len() == 1 {
                resolvers.push(HostResolverEndpoint::Encrypted(encrypted.remove(0)));
                continue;
            }
        }
        return None;
    }
    (!resolvers.is_empty()).then_some(resolvers)
}

fn parse_plain_dns_endpoint(endpoint: &str) -> Option<SocketAddr> {
    let endpoint = endpoint.trim();
    if let Ok(address) = endpoint.parse::<SocketAddr>() {
        return Some(address);
    }
    endpoint
        .split('%')
        .next()
        .and_then(|host| host.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
}

fn matching_host_mapping<'a>(mappings: &'a [HostMapping], host: &str) -> Option<&'a HostMapping> {
    if let Some((_, mapping)) = mappings
        .iter()
        .enumerate()
        .find(|(_, mapping)| mapping.matcher.is_match(host))
    {
        return Some(mapping);
    }
    mappings
        .iter()
        .enumerate()
        .filter(|mapping| {
            matches!(mapping.1.action, HostMappingAction::Resolvers(_))
                && mapping.1.resolver_parent_suffix
                && !mapping.1.pattern.contains(['*', '?', '['])
                && host
                    .strip_suffix(&mapping.1.pattern)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
        .max_by_key(|(index, mapping)| (mapping.pattern.len(), std::cmp::Reverse(*index)))
        .map(|(_, mapping)| mapping)
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
    last_access: AtomicU64,
}

#[derive(Default)]
struct CacheEvictionIndex {
    oldest: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>>,
}

impl CacheEvictionIndex {
    fn record(
        &mut self,
        cache: &HashMap<String, CacheEntry>,
        host: &str,
        access: u64,
        max_entries: usize,
    ) {
        self.oldest
            .push(std::cmp::Reverse((access, host.to_string())));
        if self.oldest.len() > max_entries.saturating_mul(4).max(1) {
            self.oldest = cache
                .iter()
                .map(|(name, entry)| {
                    std::cmp::Reverse((entry.last_access.load(Ordering::Relaxed), name.clone()))
                })
                .collect();
        }
    }

    fn evict_oldest(&mut self, cache: &mut HashMap<String, CacheEntry>) {
        while let Some(std::cmp::Reverse((access, host))) = self.oldest.pop() {
            let current = cache
                .get(&host)
                .map(|entry| entry.last_access.load(Ordering::Relaxed));
            if current == Some(access) {
                cache.remove(&host);
                return;
            }
        }
    }

    fn clear(&mut self) {
        self.oldest.clear();
    }
}

fn insert_cache_entry(
    cache: &mut HashMap<String, CacheEntry>,
    eviction: &mut CacheEvictionIndex,
    host: String,
    entry: CacheEntry,
    max_entries: usize,
) {
    if max_entries == 0 {
        return;
    }
    if !cache.contains_key(&host) && cache.len() >= max_entries {
        eviction.evict_oldest(cache);
    }
    let access = entry.last_access.load(Ordering::Relaxed);
    let indexed_host = host.clone();
    cache.insert(host, entry);
    eviction.record(cache, &indexed_host, access, max_entries);
}

/// Fake-IP pool state (198.18.0.0/15 style).
struct FakeIpPool {
    next_ipv4: u32,
    next_ipv6: u128,
    capacity: usize,
    lease: Duration,
    /// fake → domain
    by_ip: HashMap<IpAddr, String>,
    /// (domain, family) → fake
    by_name: HashMap<(String, FakeIpFamily), IpAddr>,
    /// (domain, family) → lease expiry
    expires: HashMap<(String, FakeIpFamily), Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FakeIpFamily {
    Ipv4,
    Ipv6,
}

impl FakeIpFamily {
    fn from_address(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeIpAllocation {
    Existing(IpAddr),
    New(IpAddr),
}

impl FakeIpPool {
    fn new() -> Self {
        Self::with_limits(MAX_FAKE_IP_ENTRIES, FAKE_IP_LEASE)
    }

    fn with_limits(capacity: usize, lease: Duration) -> Self {
        Self {
            next_ipv4: FAKE_IP_RANGE_START,
            next_ipv6: FAKE_IPV6_RANGE_START,
            capacity,
            lease,
            by_ip: HashMap::new(),
            by_name: HashMap::new(),
            expires: HashMap::new(),
        }
    }

    fn contains_name(&self, name: &str, family: FakeIpFamily) -> bool {
        self.by_name.contains_key(&(name.to_string(), family))
    }

    fn clear(&mut self) -> usize {
        let removed = self.by_name.len();
        self.next_ipv4 = FAKE_IP_RANGE_START;
        self.next_ipv6 = FAKE_IPV6_RANGE_START;
        self.by_ip.clear();
        self.by_name.clear();
        self.expires.clear();
        removed
    }

    fn alloc_at(
        &mut self,
        name: &str,
        family: FakeIpFamily,
        now: Instant,
    ) -> Option<FakeIpAllocation> {
        let key = (name.to_string(), family);
        if let Some(ip) = self.by_name.get(&key).copied() {
            if self.expires.get(&key).is_some_and(|expires| *expires > now) {
                return Some(FakeIpAllocation::Existing(ip));
            }
            self.by_name.remove(&key);
            self.by_ip.remove(&ip);
            self.expires.remove(&key);
        }
        if self.by_name.len() >= self.capacity {
            self.expire_all(now);
            if self.by_name.len() >= self.capacity {
                return None;
            }
        }

        let scan_limit = match family {
            FakeIpFamily::Ipv4 => (FAKE_IP_RANGE_END - FAKE_IP_RANGE_START + 1) as usize,
            FakeIpFamily::Ipv6 => (FAKE_IPV6_RANGE_END - FAKE_IPV6_RANGE_START + 1) as usize,
        };
        for _ in 0..scan_limit {
            let addr = match family {
                FakeIpFamily::Ipv4 => {
                    let candidate = self.next_ipv4;
                    self.next_ipv4 = if candidate >= FAKE_IP_RANGE_END {
                        FAKE_IP_RANGE_START
                    } else {
                        candidate + 1
                    };
                    IpAddr::V4(Ipv4Addr::from(candidate))
                }
                FakeIpFamily::Ipv6 => {
                    let candidate = self.next_ipv6;
                    self.next_ipv6 = if candidate >= FAKE_IPV6_RANGE_END {
                        FAKE_IPV6_RANGE_START
                    } else {
                        candidate + 1
                    };
                    IpAddr::V6(Ipv6Addr::from(candidate))
                }
            };
            if self.by_ip.contains_key(&addr) {
                continue;
            }
            self.by_ip.insert(addr, name.to_string());
            self.by_name.insert(key.clone(), addr);
            self.expires.insert(key.clone(), now + self.lease);
            return Some(FakeIpAllocation::New(addr));
        }
        None
    }

    fn restore(&mut self, leases: Vec<PersistedFakeIpLease>, now: Instant, now_unix: u64) {
        for lease in leases.into_iter().take(self.capacity) {
            if lease.expires_at_unix <= now_unix
                || lease.name.is_empty()
                || lease.name.chars().any(char::is_control)
            {
                continue;
            }
            let address = lease.address;
            let family = FakeIpFamily::from_address(address);
            let valid_range = match address {
                IpAddr::V4(address) => {
                    let raw = u32::from(address);
                    (FAKE_IP_RANGE_START..=FAKE_IP_RANGE_END).contains(&raw)
                        || ((LEGACY_FAKE_IP_RANGE_START..FAKE_IP_RANGE_START).contains(&raw)
                            && raw & 0xff > 1)
                }
                IpAddr::V6(address) => {
                    (FAKE_IPV6_RANGE_START..=FAKE_IPV6_RANGE_END).contains(&u128::from(address))
                }
            };
            let key = (lease.name.clone(), family);
            if !valid_range || self.by_name.contains_key(&key) || self.by_ip.contains_key(&address)
            {
                continue;
            }
            let remaining = Duration::from_secs(lease.expires_at_unix - now_unix);
            self.by_ip.insert(address, lease.name.clone());
            self.by_name.insert(key.clone(), address);
            self.expires.insert(key, now + remaining);
        }
    }

    fn persisted_lease(
        &self,
        name: &str,
        family: FakeIpFamily,
        address: IpAddr,
        now: Instant,
        now_unix: u64,
    ) -> Option<PersistedFakeIpLease> {
        let remaining = self
            .expires
            .get(&(name.to_ascii_lowercase(), family))?
            .checked_duration_since(now)?;
        Some(PersistedFakeIpLease {
            name: name.to_string(),
            address,
            expires_at_unix: now_unix.saturating_add(remaining.as_secs()),
        })
    }

    fn expire_all(&mut self, now: Instant) {
        let expired: Vec<(String, FakeIpFamily)> = self
            .expires
            .iter()
            .filter(|(_, expires)| **expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.expires.remove(&key);
            if let Some(ip) = self.by_name.remove(&key) {
                self.by_ip.remove(&ip);
            }
        }
    }

    #[allow(dead_code)] // reverse lookup used by fake_ip_domain below
    fn lookup_domain(&mut self, ip: IpAddr, now: Instant) -> Option<&str> {
        let name = self.by_ip.get(&ip)?.clone();
        let key = (name.clone(), FakeIpFamily::from_address(ip));
        if self.expires.get(&key).is_none_or(|expires| *expires <= now) {
            self.expires.remove(&key);
            self.by_name.remove(&key);
            self.by_ip.remove(&ip);
            return None;
        }
        self.by_ip.get(&ip).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RealIpMappingKey {
    client: IpAddr,
    address: IpAddr,
}

struct RealIpMappingEntry {
    name: String,
    expires: Instant,
    generation: u64,
}

#[derive(Default)]
struct RealIpDomainMap {
    by_key: HashMap<RealIpMappingKey, RealIpMappingEntry>,
    order: VecDeque<(u64, RealIpMappingKey)>,
    generation: u64,
}

impl RealIpDomainMap {
    fn remember(&mut self, client: IpAddr, name: &str, addresses: &[IpAddr], now: Instant) {
        self.expire(now);
        let client = normalize_mapping_client(client);
        for &address in addresses {
            let key = RealIpMappingKey { client, address };
            if !self.by_key.contains_key(&key) && self.by_key.len() >= MAX_REAL_IP_MAPPINGS {
                self.evict_oldest();
            }
            self.generation = self.generation.wrapping_add(1).max(1);
            let generation = self.generation;
            self.by_key.insert(
                key,
                RealIpMappingEntry {
                    name: normalize_name(name),
                    expires: now + REAL_IP_MAPPING_TTL,
                    generation,
                },
            );
            self.order.push_back((generation, key));
        }
        if self.order.len() > MAX_REAL_IP_MAPPINGS * 2 {
            let mut current = self
                .by_key
                .iter()
                .map(|(key, entry)| (entry.generation, *key))
                .collect::<Vec<_>>();
            current.sort_unstable_by_key(|(generation, _)| *generation);
            self.order = current.into();
        }
    }

    fn lookup(&mut self, client: IpAddr, address: IpAddr, now: Instant) -> Option<String> {
        self.expire(now);
        let key = RealIpMappingKey {
            client: normalize_mapping_client(client),
            address,
        };
        self.by_key.get(&key).map(|entry| entry.name.clone())
    }

    fn len(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.by_key.len()
    }

    fn clear(&mut self) -> usize {
        let removed = self.by_key.len();
        self.by_key.clear();
        self.order.clear();
        removed
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(generation, key)) = self.order.front() {
            match self.by_key.get(&key) {
                None => {
                    self.order.pop_front();
                }
                Some(entry) if entry.generation != generation => {
                    self.order.pop_front();
                }
                Some(entry) if entry.expires <= now => {
                    self.order.pop_front();
                    self.by_key.remove(&key);
                }
                Some(_) => break,
            }
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((generation, key)) = self.order.pop_front() {
            if self
                .by_key
                .get(&key)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.by_key.remove(&key);
                return;
            }
        }
    }
}

fn normalize_mapping_client(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

pub(crate) struct DnsQueryDiagnostic {
    pub name: String,
    pub source: String,
    pub cached: bool,
    pub addresses: Vec<IpAddr>,
    pub steps: Vec<ControlDnsStep>,
}

pub(crate) struct DnsCacheDumpEntry {
    pub domain: String,
    pub address: Vec<String>,
    pub expires_in: u64,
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

struct RealResolution {
    ips: Vec<IpAddr>,
    source: &'static str,
    cached: bool,
    upstream_failed: bool,
    steps: Vec<ControlDnsStep>,
}

struct ClientAddressResolution {
    ips: Vec<IpAddr>,
    fake: bool,
    upstream_failed: bool,
}

enum HostLookup<'a> {
    None {
        name: String,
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
struct AddressAnswer {
    ips: Vec<IpAddr>,
    ttl: Option<Duration>,
}

/// Result of one upstream-ladder run, shared with concurrent same-name
/// queries through singleflight.
struct UpstreamOutcome {
    ips: Vec<IpAddr>,
    ttl: Option<Duration>,
    source: &'static str,
    failed: bool,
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

impl Drop for RefreshCleanup {
    fn drop(&mut self) {
        self.refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.host);
    }
}

impl Drop for InflightCleanup {
    fn drop(&mut self) {
        let inflight = Arc::clone(&self.inflight);
        let host = std::mem::take(&mut self.host);
        let id = self.id;
        // Skip silently outside a runtime: nothing can drive the resolver
        // there anyway, and spawning would panic.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        drop(handle.spawn(async move {
            let mut map = inflight.lock().await;
            if map.get(&host).is_some_and(|entry| entry.id == id) {
                map.remove(&host);
            }
        }));
    }
}

/// Shared DNS resolver.
pub struct DnsResolver {
    weak_self: Weak<DnsResolver>,
    cfg: DnsConfig,
    cache: RwLock<HashMap<String, CacheEntry>>,
    cache_eviction: std::sync::Mutex<CacheEvictionIndex>,
    cache_clock: AtomicU64,
    cache_resolver_id: u64,
    cache_epoch: AtomicU64,
    refreshing: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    refresh_successes_total: AtomicU64,
    refresh_failures_total: AtomicU64,
    fake: RwLock<FakeIpPool>,
    real: RwLock<RealIpDomainMap>,
    fake_store: Option<Arc<FakeIpStore>>,
    /// In-flight upstream resolutions keyed by name, for singleflight.
    inflight: Arc<tokio::sync::Mutex<HashMap<String, InflightEntry>>>,
    /// Bounds distinct upstream leaders before they enter the inflight map or
    /// open transport resources. Same-name followers do not consume permits.
    inflight_permits: Arc<tokio::sync::Semaphore>,
    /// Monotonic ids handed to singleflight flights for entry comparison.
    flight_ids: AtomicU64,
    http: arc_swap::ArcSwap<reqwest::Client>,
    tcp_pool: PlainTcpPool,
    dot_pool: DotPool,
    doq_pool: SessionCache<DoqSessionKey, DoqSession>,
    doh3_pool: SessionCache<Doh3SessionKey, Doh3Session>,
    outbound_dns_pool: OutboundDnsConnPool,
    /// Last authoritative bootstrap result per encrypted endpoint, so the
    /// bootstrap-free pool lookup routes IP rules the same way as the
    /// dial-time route while retaining every same-policy Happy Eyeballs
    /// candidate.
    bootstrap_addresses: std::sync::Mutex<HashMap<(String, u16), ResolvedAddresses>>,
    outbound: Option<EncryptedDnsOutbound>,
}

#[cfg(test)]
mod inflight_limit_tests {
    use super::{DnsConfig, DnsResolver, MAX_DISTINCT_UPSTREAM_FLIGHTS};
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn capacity_waiters_do_not_enter_the_inflight_map() {
        let resolver = DnsResolver::new(DnsConfig::default());
        let permits = Arc::clone(&resolver.inflight_permits)
            .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
            .await
            .expect("semaphore remains open");
        let task = tokio::spawn({
            let resolver = Arc::clone(&resolver);
            async move {
                resolver
                    .resolve_upstream_singleflight("bounded.example")
                    .await
            }
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!task.is_finished());
        assert!(resolver.inflight.lock().await.is_empty());

        task.abort();
        let _ = task.await;
        drop(permits);
        assert_eq!(
            resolver.inflight_permits.available_permits(),
            MAX_DISTINCT_UPSTREAM_FLIGHTS
        );
    }
}

#[derive(Clone)]
struct EncryptedDnsOutbound {
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    geoip: Arc<GeoDb>,
}

/// Outbound route chosen for an encrypted DNS endpoint.
struct EncryptedEndpointRoute {
    policy: String,
    resolved_addresses: ResolvedAddresses,
}

impl DnsResolver {
    #[cfg(test)]
    pub fn new(cfg: DnsConfig) -> Arc<Self> {
        Self::new_inner(cfg, None)
    }

    pub(crate) fn new_with_outbound(
        cfg: DnsConfig,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
    ) -> Arc<Self> {
        Self::new_inner(
            cfg,
            Some(EncryptedDnsOutbound {
                router,
                engine,
                geoip,
            }),
        )
    }

    pub(crate) async fn new_persistent_with_outbound(
        cfg: DnsConfig,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
        fake_store: Arc<FakeIpStore>,
    ) -> Arc<Self> {
        Self::new_inner_persistent(
            cfg,
            Some(EncryptedDnsOutbound {
                router,
                engine,
                geoip,
            }),
            fake_store,
        )
        .await
    }

    fn new_inner(cfg: DnsConfig, outbound: Option<EncryptedDnsOutbound>) -> Arc<Self> {
        Self::new_inner_with_fake_store(cfg, outbound, None)
    }

    async fn new_inner_persistent(
        cfg: DnsConfig,
        outbound: Option<EncryptedDnsOutbound>,
        fake_store: Arc<FakeIpStore>,
    ) -> Arc<Self> {
        if let Some(error) = fake_store.take_load_warning() {
            warn!(error = %error, "fake-IP state ignored; starting with an empty pool");
        }
        let leases = fake_store.snapshot().await;
        let resolver = Self::new_inner_with_fake_store(cfg, outbound, Some(fake_store));
        resolver
            .fake
            .write()
            .await
            .restore(leases, Instant::now(), unix_time_seconds());
        resolver
    }

    fn new_inner_with_fake_store(
        cfg: DnsConfig,
        outbound: Option<EncryptedDnsOutbound>,
        fake_store: Option<Arc<FakeIpStore>>,
    ) -> Arc<Self> {
        crate::runtime::ensure_rustls_provider();
        if cfg.follow_outbound {
            info!("dns: encrypted DNS follows outbound rules and policy selection");
        }
        if !cfg.encrypted.is_empty() {
            info!(
                count = cfg.encrypted.len(),
                skip_cert = cfg.skip_cert_verify,
                "dns: dedicated stream/encrypted upstreams configured"
            );
        } else if cfg.encrypted_configured {
            warn!(
                "dns: dedicated DNS was explicitly configured but no supported upstream is usable; target queries will fail closed"
            );
        }
        let http = dns_http_client(cfg.skip_cert_verify);
        Arc::new_cyclic(|weak_self| Self {
            weak_self: weak_self.clone(),
            cfg,
            cache: RwLock::new(HashMap::new()),
            cache_eviction: std::sync::Mutex::new(CacheEvictionIndex::default()),
            cache_clock: AtomicU64::new(1),
            cache_resolver_id: NEXT_DNS_RESOLVER_ID.fetch_add(1, Ordering::Relaxed),
            cache_epoch: AtomicU64::new(1),
            refreshing: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            refresh_successes_total: AtomicU64::new(0),
            refresh_failures_total: AtomicU64::new(0),
            fake: RwLock::new(FakeIpPool::new()),
            real: RwLock::new(RealIpDomainMap::default()),
            fake_store,
            inflight: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            inflight_permits: Arc::new(tokio::sync::Semaphore::new(MAX_DISTINCT_UPSTREAM_FLIGHTS)),
            flight_ids: AtomicU64::new(0),
            http: arc_swap::ArcSwap::from_pointee(http),
            tcp_pool: PlainTcpPool::default(),
            dot_pool: DotPool::default(),
            doq_pool: SessionCache::new("dns-doq", DOQ_POOL_CAPACITY),
            doh3_pool: SessionCache::new("dns-doh3", DOH3_POOL_CAPACITY),
            outbound_dns_pool: OutboundDnsConnPool::default(),
            bootstrap_addresses: std::sync::Mutex::new(HashMap::new()),
            outbound,
        })
    }

    pub fn config(&self) -> &DnsConfig {
        &self.cfg
    }

    pub(crate) fn cache_token(&self) -> DnsCacheToken {
        DnsCacheToken {
            resolver_id: self.cache_resolver_id,
            epoch: self.cache_epoch.load(Ordering::Acquire),
        }
    }

    /// Select a direct IP mapping for a proxied request without following
    /// aliases or invoking resolver mappings. The first matching `[Host]`
    /// item wins, matching normal local-host lookup ordering.
    pub(crate) fn local_proxy_target(&self, host: &str) -> Option<IpAddr> {
        let host = normalize_name(host);
        if host.parse::<IpAddr>().is_ok() {
            return None;
        }
        let addresses = if self.cfg.host_mappings.is_empty() {
            self.cfg.static_hosts.get(&host)?
        } else {
            let mapping = matching_host_mapping(&self.cfg.host_mappings, &host)?;
            match &mapping.action {
                HostMappingAction::Addresses(addresses) => addresses,
                HostMappingAction::Alias(_)
                | HostMappingAction::Resolvers(_)
                | HostMappingAction::Script(_)
                | HostMappingAction::Invalid => return None,
            }
        };
        choose_local_proxy_address(addresses, self.cfg.ipv6, |len| rand::random_range(0..len))
    }

    fn encrypted_dns_enabled(&self) -> bool {
        self.cfg.encrypted_configured || !self.cfg.encrypted.is_empty()
    }

    fn host_lookup(&self, host: &str) -> HostLookup<'_> {
        let mut current = normalize_name(host);
        if self.cfg.host_mappings.is_empty() {
            if let Some(addresses) = self.cfg.static_hosts.get(&current) {
                return HostLookup::Addresses {
                    name: current,
                    addresses,
                };
            }
            return HostLookup::None { name: current };
        }
        let mut visited = std::collections::HashSet::new();
        for _ in 0..=MAX_HOST_ALIAS_DEPTH {
            if !visited.insert(current.clone()) {
                return HostLookup::Invalid;
            }
            let Some(mapping) = matching_host_mapping(&self.cfg.host_mappings, &current) else {
                return HostLookup::None { name: current };
            };
            match &mapping.action {
                HostMappingAction::Addresses(addresses) => {
                    return HostLookup::Addresses {
                        name: current,
                        addresses,
                    };
                }
                HostMappingAction::Resolvers(resolvers) => {
                    return HostLookup::Resolvers {
                        name: current,
                        resolvers,
                    };
                }
                HostMappingAction::Alias(alias) => current.clone_from(alias),
                HostMappingAction::Script(script) => {
                    return HostLookup::Script {
                        name: current,
                        script: script.clone(),
                    };
                }
                HostMappingAction::Invalid => return HostLookup::Invalid,
            }
        }
        HostLookup::Invalid
    }

    /// Relays a DNS query whose answer cannot be represented by the address
    /// cache. The upstream ladder mirrors real-address resolution, but keeps
    /// the complete wire response so record types, rcodes, and every section
    /// retain their original semantics.
    async fn relay_message(&self, query: &[u8], host: &str) -> Result<Vec<u8>> {
        let mut last_error = None;
        let mut explicit_resolver = false;

        match self.host_lookup(host) {
            HostLookup::Resolvers { resolvers, .. } => {
                explicit_resolver = true;
                match self.relay_host_resolvers(resolvers, query).await {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error.context("domain DNS servers failed")),
                }
            }
            HostLookup::Invalid => bail!("invalid [Host] mapping for `{host}`"),
            HostLookup::None { .. } if self.cfg.host_mappings.is_empty() => {
                if let Some(servers) = domain_servers_for(&self.cfg.domain_servers, host) {
                    explicit_resolver = true;
                    match race_first_response(
                        servers
                            .iter()
                            .map(|server| udp_exchange_message(*server, query)),
                    )
                    .await
                    {
                        Ok(response) => return Ok(response),
                        Err(error) => {
                            last_error = Some(error.context("domain DNS servers failed"));
                        }
                    }
                }
            }
            HostLookup::None { .. } | HostLookup::Addresses { .. } | HostLookup::Script { .. } => {}
        }

        if !explicit_resolver && uses_system_hostname_resolver(host) {
            return system_resolver_message(query)
                .await
                .context("system resolver failed for special hostname");
        }

        if self.encrypted_dns_enabled() {
            if self.cfg.encrypted.is_empty() {
                bail!("dedicated DNS was configured but no supported upstream is available");
            }
            return race_first_response(
                self.cfg
                    .encrypted
                    .iter()
                    .map(|upstream| self.exchange_relay_message(upstream, query)),
            )
            .await
            .context("dedicated DNS upstreams failed");
        }

        if !self.cfg.servers.is_empty() {
            match race_first_response(
                self.cfg
                    .servers
                    .iter()
                    .map(|server| udp_exchange_message(*server, query)),
            )
            .await
            {
                Ok(response) => return Ok(response),
                Err(error) => last_error = Some(error.context("plain DNS servers failed")),
            }
        }

        if self.cfg.use_system_resolvers {
            match system_dns_servers() {
                Ok(system_servers) => match race_first_response(
                    system_servers
                        .into_iter()
                        .filter(|server| self.cfg.ipv6 || server.is_ipv4())
                        .map(|server| udp_exchange_message(server, query)),
                )
                .await
                {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error.context("system DNS servers failed")),
                },
                Err(error) => {
                    last_error = Some(match last_error {
                        Some(previous) => {
                            error.context(format!("previous DNS tier failed: {previous:#}"))
                        }
                        None => error,
                    })
                }
            }
        }

        if self.cfg.failed_servers.is_empty() {
            return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS resolver chain failed")));
        }

        match race_first_response(
            self.cfg
                .failed_servers
                .iter()
                .map(|server| self.relay_failed_server(server, query)),
        )
        .await
        {
            Ok(response) => Ok(response),
            Err(error) => Err(match last_error {
                Some(previous) => error.context(format!("previous DNS tier failed: {previous:#}")),
                None => error.context("failed-server DNS endpoints failed"),
            }),
        }
    }

    async fn relay_host_resolvers(
        &self,
        resolvers: &[HostResolverEndpoint],
        query: &[u8],
    ) -> Result<Vec<u8>> {
        race_first_response(resolvers.iter().map(|resolver| async move {
            match resolver {
                HostResolverEndpoint::Plain(server) => udp_exchange_message(*server, query).await,
                HostResolverEndpoint::Encrypted(upstream) => {
                    self.exchange_relay_message(upstream, query).await
                }
                HostResolverEndpoint::System if self.cfg.fake_ip_enabled => {
                    race_first_response(
                        system_dns_servers()?
                            .into_iter()
                            .map(|server| udp_exchange_message(server, query)),
                    )
                    .await
                }
                HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {
                    system_resolver_message(query).await
                }
            }
        }))
        .await
    }

    async fn relay_failed_server(
        &self,
        upstream: &DnsFallbackUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        match upstream {
            DnsFallbackUpstream::Udp(server) => udp_exchange_message(*server, query).await,
            DnsFallbackUpstream::Tcp { host, port } => {
                let response = self.tcp_exchange_direct(host, *port, query).await?;
                validate_dns_response_for_relay(query, &response, false)?;
                Ok(response)
            }
        }
    }

    fn pre_matching_policy(&self, host: &str, client: Option<SocketAddr>) -> Option<String> {
        let outbound = self.outbound.as_ref()?;
        let detail = outbound.router.match_pre_matching(
            &RequestMeta {
                host: host.to_string(),
                protocol: Some("DNS".into()),
                src_ip: client.map(|address| address.ip()),
                src_port: client.map(|address| address.port()),
                ..Default::default()
            },
            Some(&outbound.geoip),
        )?;
        Some(detail.policy)
    }

    async fn exchange_relay_message(
        &self,
        upstream: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let response = self.exchange_encrypted(upstream, query).await?;
        validate_dns_response_for_relay(query, &response, false)?;
        Ok(response)
    }

    pub(crate) fn should_hijack(&self, destination: SocketAddr) -> bool {
        self.cfg
            .hijack_rules
            .iter()
            .any(|rule| rule.matches(destination))
    }

    /// Reverse fake-IP → domain for transparent data-plane routing.
    pub async fn fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.fake
            .write()
            .await
            .lookup_domain(ip, Instant::now())
            .map(|s| s.to_string())
    }

    /// Recover the domain associated with a transparent destination.
    /// Fake addresses suppress the synthetic destination IP; redir-host
    /// mappings retain the real IP so ordered IP rules can still evaluate it.
    pub(crate) async fn transparent_target(
        &self,
        client: IpAddr,
        destination: IpAddr,
    ) -> TransparentDnsTarget {
        if let Some(host) = self.fake_ip_domain(destination).await {
            return TransparentDnsTarget { host, ip: None };
        }
        let host = self
            .real
            .write()
            .await
            .lookup(client, destination, Instant::now())
            .unwrap_or_else(|| destination.to_string());
        TransparentDnsTarget {
            host,
            ip: Some(destination),
        }
    }

    async fn remember_real_answers(&self, client: IpAddr, name: &str, addresses: &[IpAddr]) {
        if !addresses.is_empty() {
            self.real
                .write()
                .await
                .remember(client, name, addresses, Instant::now());
        }
    }

    /// Whether this host must use real IP (always-real-ip list or static mapping).
    pub fn must_real_ip(&self, host: &str, port: u16) -> bool {
        if host.parse::<IpAddr>().is_ok() {
            return true;
        }
        if uses_system_hostname_resolver(host) {
            return true;
        }
        if matches!(self.host_lookup(host), HostLookup::Addresses { .. }) {
            return true;
        }
        self.cfg.always_real_ip.matches(host, port)
    }

    /// Resolve for data-plane dial: **always real IPs** (never fake).
    pub async fn resolve(&self, host: &str) -> Vec<IpAddr> {
        self.resolve_inner(host, /*allow_fake*/ false).await
    }

    /// Resolve a proxy transport endpoint without applying `[Host]` items.
    ///
    /// Surge excludes proxy-server hostnames from local host mappings to avoid
    /// recursive endpoint resolution. Global dedicated/plain/system DNS and
    /// `/etc/hosts` remain available.
    pub(crate) async fn resolve_proxy_server(&self, host: &str) -> Vec<IpAddr> {
        let absolute_simple = is_absolute_simple_name(host);
        let host = normalize_name(host);
        if host.is_empty() {
            return Vec::new();
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return (self.cfg.ipv6 || ip.is_ipv4())
                .then_some(ip)
                .into_iter()
                .collect();
        }
        let mut ips = if self.cfg.read_etc_hosts {
            lookup_etc_hosts(&host).await
        } else {
            Vec::new()
        };
        if ips.is_empty() {
            let query_name = if absolute_simple {
                format!("{host}.")
            } else {
                host.clone()
            };
            ips = self
                .run_upstream_chain_inner(&query_name, false)
                .await
                .ips
                .clone();
        }
        if !self.cfg.ipv6 {
            ips.retain(IpAddr::is_ipv4);
        }
        ips
    }

    /// Resolve a long-lived transport endpoint without reusing an older
    /// positive answer from Spike's shared DNS cache.
    pub(crate) async fn resolve_fresh(&self, host: &str) -> Vec<IpAddr> {
        self.resolve_proxy_server(host).await
    }

    /// Resolve for DNS hijack answers: may return fake-IP unless always-real-ip.
    #[cfg(test)]
    pub async fn resolve_for_client(&self, host: &str, qtype: u16) -> Vec<IpAddr> {
        self.resolve_for_client_family(host, qtype, None).await.ips
    }

    async fn resolve_for_client_family(
        &self,
        host: &str,
        qtype: u16,
        client_family: Option<FakeIpFamily>,
    ) -> ClientAddressResolution {
        let host_l = normalize_name(host);
        if self.must_real_ip(host, 0) || !self.cfg.fake_ip_enabled {
            let resolution = self.resolve_real_with_trace(host, false).await;
            let mut ips = resolution.ips;
            if qtype == 1 {
                ips.retain(|i| i.is_ipv4());
            } else if qtype == 28 {
                ips.retain(|i| i.is_ipv6());
            }
            return ClientAddressResolution {
                ips,
                fake: false,
                upstream_failed: resolution.upstream_failed,
            };
        }
        let family = match qtype {
            1 => FakeIpFamily::Ipv4,
            28 if self.cfg.ipv6 => FakeIpFamily::Ipv6,
            28 => {
                return ClientAddressResolution {
                    ips: Vec::new(),
                    fake: false,
                    upstream_failed: false,
                };
            }
            _ => {
                return ClientAddressResolution {
                    ips: self.resolve_inner(&host_l, false).await,
                    fake: false,
                    upstream_failed: false,
                };
            }
        };
        if client_family.is_some_and(|client_family| client_family != family) {
            return ClientAddressResolution {
                ips: Vec::new(),
                fake: false,
                upstream_failed: false,
            };
        }
        if !matches!(qtype, 1 | 28) {
            return ClientAddressResolution {
                ips: self.resolve_inner(&host_l, false).await,
                fake: false,
                upstream_failed: false,
            };
        }
        match self.allocate_fake_ip(&host_l, family).await {
            Some(fake) => ClientAddressResolution {
                ips: vec![fake],
                fake: true,
                upstream_failed: false,
            },
            None => {
                debug!(host = %host_l, "fake-IP pool is full; returning real addresses");
                let resolution = self.resolve_real_with_trace(&host_l, false).await;
                let mut ips = resolution.ips;
                ips.retain(|address| match family {
                    FakeIpFamily::Ipv4 => address.is_ipv4(),
                    FakeIpFamily::Ipv6 => address.is_ipv6(),
                });
                ClientAddressResolution {
                    ips,
                    fake: false,
                    upstream_failed: resolution.upstream_failed,
                }
            }
        }
    }

    pub(crate) async fn query_diagnostic(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
    ) -> Result<DnsQueryDiagnostic> {
        if !matches!(qtype, 1 | 28) {
            bail!("DNS query type must be A or AAAA");
        }
        let name = validate_query_name(name)?;
        if client_mode && !self.must_real_ip(&name, 0) && self.cfg.fake_ip_enabled {
            if qtype == 28 && !self.cfg.ipv6 {
                return Ok(DnsQueryDiagnostic {
                    name,
                    source: "none".into(),
                    cached: false,
                    addresses: Vec::new(),
                    steps: vec![ControlDnsStep {
                        stage: "fake-ip".into(),
                        status: "aaaa-suppressed".into(),
                        latency_ms: 0,
                    }],
                });
            }

            let started = Instant::now();
            let family = if qtype == 1 {
                FakeIpFamily::Ipv4
            } else {
                FakeIpFamily::Ipv6
            };
            let existed = self.fake.read().await.contains_name(&name, family);
            if let Some(address) = self.allocate_fake_ip(&name, family).await {
                return Ok(DnsQueryDiagnostic {
                    name,
                    source: "fake-ip".into(),
                    cached: existed,
                    addresses: vec![address],
                    steps: vec![ControlDnsStep {
                        stage: "fake-ip".into(),
                        status: if existed {
                            "hit-deferred"
                        } else {
                            "allocated-deferred"
                        }
                        .into(),
                        latency_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    }],
                });
            }

            let mut resolution = self.resolve_real_with_trace(&name, true).await;
            resolution.ips.retain(IpAddr::is_ipv4);
            record_dns_step(
                &mut resolution.steps,
                true,
                "fake-ip",
                "pool-full-real-fallback",
                started,
            );
            return Ok(DnsQueryDiagnostic {
                name,
                source: if resolution.ips.is_empty() {
                    "none".into()
                } else {
                    resolution.source.into()
                },
                cached: resolution.cached,
                addresses: resolution.ips,
                steps: resolution.steps,
            });
        }

        let mut resolution = self.resolve_real_with_trace(&name, true).await;
        if qtype == 1 {
            resolution.ips.retain(IpAddr::is_ipv4);
        } else {
            resolution.ips.retain(IpAddr::is_ipv6);
        }
        if client_mode {
            resolution.steps.push(ControlDnsStep {
                stage: "fake-ip".into(),
                status: "bypassed".into(),
                latency_ms: 0,
            });
        }
        Ok(DnsQueryDiagnostic {
            name,
            source: if resolution.ips.is_empty() {
                "none".into()
            } else {
                resolution.source.into()
            },
            cached: resolution.cached,
            addresses: resolution.ips,
            steps: resolution.steps,
        })
    }

    async fn allocate_fake_ip(&self, name: &str, family: FakeIpFamily) -> Option<IpAddr> {
        let now = Instant::now();
        let now_unix = unix_time_seconds();
        let (address, lease) = {
            let mut pool = self.fake.write().await;
            let allocation = pool.alloc_at(name, family, now)?;
            let (address, lease) = match allocation {
                FakeIpAllocation::Existing(address) => (address, None),
                FakeIpAllocation::New(address) => {
                    let lease = self
                        .fake_store
                        .as_ref()
                        .and_then(|_| pool.persisted_lease(name, family, address, now, now_unix));
                    (address, lease)
                }
            };
            (address, lease)
        };
        if let (Some(store), Some(lease)) = (&self.fake_store, lease)
            && let Err(error) = store.upsert_deferred(lease).await
        {
            warn!(error = %error, "persist fake-IP state failed; keeping in-memory mapping");
        }
        Some(address)
    }

    pub(crate) async fn flush(&self) -> Result<DnsFlushResult> {
        let cache_entries_removed = {
            let mut cache = self.cache.write().await;
            let removed = cache.len();
            cache.clear();
            self.cache_eviction
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
            self.cache_epoch.fetch_add(1, Ordering::Release);
            removed
        };
        let fake_ip_entries_removed = self.fake.write().await.clear();
        let real_ip_mappings_removed = self.real.write().await.clear();
        if let Some(store) = &self.fake_store {
            store
                .clear()
                .await
                .context("clear persisted fake-IP state")?;
        }
        Ok(DnsFlushResult {
            cache_entries_removed,
            fake_ip_entries_removed,
            real_ip_mappings_removed,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    pub(crate) async fn invalidate_network_state(&self) -> usize {
        let cache_entries_removed = {
            let mut cache = self.cache.write().await;
            let removed = cache.len();
            cache.clear();
            self.cache_eviction
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
            self.cache_epoch.fetch_add(1, Ordering::Release);
            removed
        };
        self.refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.real.write().await.clear();
        self.inflight.lock().await.clear();
        self.bootstrap_addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.tcp_pool.clear();
        self.dot_pool.clear();
        self.doq_pool.retain(|_| false);
        self.doh3_pool.retain(|_| false);
        self.outbound_dns_pool.clear();
        self.http
            .store(Arc::new(dns_http_client(self.cfg.skip_cert_verify)));
        cache_entries_removed
    }

    pub(crate) async fn dump_cache(&self, limit: usize) -> Vec<DnsCacheDumpEntry> {
        let now = Instant::now();
        let cache = self.cache.read().await;
        let mut entries = cache
            .iter()
            .map(|(name, entry)| DnsCacheDumpEntry {
                domain: name.clone(),
                address: entry.ips.iter().map(ToString::to_string).collect(),
                expires_in: entry.expires.saturating_duration_since(now).as_secs(),
            })
            .collect::<Vec<_>>();
        drop(cache);
        entries.sort_by(|left, right| left.domain.cmp(&right.domain));
        if entries.len() > limit {
            entries.truncate(limit);
        }
        entries
    }

    pub(crate) async fn measure_delay(&self) -> Result<u64, String> {
        let started = Instant::now();
        match self.query_diagnostic("dns-delay.invalid", 1, false).await {
            Ok(_) => Ok(started.elapsed().as_millis().max(1) as u64),
            Err(error) => Err(error.to_string()),
        }
    }

    pub(crate) async fn metrics(&self) -> DnsMetricsSnapshot {
        let now = Instant::now();
        let cache = self.cache.read().await;
        let cache_entries = cache.len();
        let stale_cache_entries = cache.values().filter(|entry| entry.expires <= now).count();
        drop(cache);
        let refreshing_entries = self
            .refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let fake_ip_entries = self.fake.read().await.by_name.len();
        let real_ip_mappings = self.real.write().await.len(now);
        DnsMetricsSnapshot {
            cache_entries,
            stale_cache_entries,
            refreshing_entries,
            refresh_successes_total: self.refresh_successes_total.load(Ordering::Relaxed),
            refresh_failures_total: self.refresh_failures_total.load(Ordering::Relaxed),
            fake_ip_entries,
            real_ip_mappings,
        }
    }

    async fn resolve_inner(&self, host: &str, _allow_fake: bool) -> Vec<IpAddr> {
        self.resolve_real_with_trace(host, false).await.ips
    }

    async fn resolve_real_with_trace(&self, host: &str, trace: bool) -> RealResolution {
        let normalized_host = normalize_name(host);
        let absolute_simple = is_absolute_simple_name(host);
        let original_host = if absolute_simple {
            format!("{normalized_host}.")
        } else {
            normalized_host.clone()
        };
        let host_lookup = self.host_lookup(&normalized_host);
        let host = match &host_lookup {
            HostLookup::None { name }
            | HostLookup::Addresses { name, .. }
            | HostLookup::Resolvers { name, .. }
            | HostLookup::Script { name, .. } => name.clone(),
            HostLookup::Invalid => {
                let mut steps = Vec::new();
                record_dns_step(
                    &mut steps,
                    trace,
                    "static-host",
                    "invalid-alias",
                    Instant::now(),
                );
                return RealResolution {
                    ips: Vec::new(),
                    source: "none",
                    cached: false,
                    upstream_failed: false,
                    steps,
                };
            }
        };
        let mut steps = Vec::new();
        if host.is_empty() {
            record_dns_step(&mut steps, trace, "input", "invalid", Instant::now());
            return RealResolution {
                ips: Vec::new(),
                source: "none",
                cached: false,
                upstream_failed: false,
                steps,
            };
        }
        let started = Instant::now();
        if let Ok(ip) = host.parse::<IpAddr>() {
            record_dns_step(&mut steps, trace, "literal", "hit", started);
            return RealResolution {
                ips: vec![ip],
                source: "literal",
                cached: false,
                upstream_failed: false,
                steps,
            };
        }
        record_dns_step(&mut steps, trace, "literal", "miss", started);

        let started = Instant::now();
        let (resolution_epoch, stale) = {
            let cache = self.cache.read().await;
            // Reading the epoch while holding the cache read lock gives flush
            // a clear linearization point. A query that started before flush
            // may finish, but cannot repopulate the cleared cache afterwards.
            let epoch = self.cache_epoch.load(Ordering::Acquire);
            if let Some(entry) = cache.get(&original_host) {
                let access = self.cache_clock.fetch_add(1, Ordering::Relaxed);
                entry.last_access.store(access, Ordering::Relaxed);
                self.cache_eviction
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .record(&cache, &original_host, access, MAX_DNS_CACHE_ENTRIES);
                let now = Instant::now();
                if entry.expires > now {
                    record_dns_step(&mut steps, trace, "cache", "hit", started);
                    return RealResolution {
                        ips: entry.ips.clone(),
                        source: "cache",
                        cached: true,
                        upstream_failed: false,
                        steps,
                    };
                }
                (epoch, Some(entry.ips.clone()))
            } else {
                (epoch, None)
            }
        };
        if let Some(ips) = stale {
            record_dns_step(&mut steps, trace, "cache", "stale-refreshing", started);
            self.spawn_optimistic_refresh(original_host.clone(), resolution_epoch);
            return RealResolution {
                ips,
                source: "cache-stale",
                cached: true,
                upstream_failed: false,
                steps,
            };
        }
        record_dns_step(&mut steps, trace, "cache", "miss", started);

        let mut ips = Vec::new();
        let mut source = "none";
        let mut ttl = None;
        let mut upstream_failed = false;

        let started = Instant::now();
        if let HostLookup::Addresses { addresses, .. } = &host_lookup {
            ips.extend(addresses.iter().copied());
            source = "static-host";
        }
        record_dns_step(
            &mut steps,
            trace,
            "static-host",
            if ips.is_empty() { "miss" } else { "hit" },
            started,
        );

        let started = Instant::now();
        if ips.is_empty() {
            if self.cfg.read_etc_hosts {
                ips.extend(lookup_etc_hosts(&host).await);
                if !ips.is_empty() {
                    source = "etc-hosts";
                }
                record_dns_step(
                    &mut steps,
                    trace,
                    "etc-hosts",
                    if ips.is_empty() { "miss" } else { "hit" },
                    started,
                );
            } else {
                record_dns_step(&mut steps, trace, "etc-hosts", "disabled", started);
            }
        } else {
            record_dns_step(&mut steps, trace, "etc-hosts", "skipped", started);
        }

        // The upstream ladder (domain servers, encrypted, plain, system) runs
        // under singleflight so concurrent misses for the same name share one
        // upstream round trip. The leader records the ladder steps; joined
        // callers replay them for diagnostics.
        let mut led_upstream = true;
        if ips.is_empty() {
            let upstream_host = if absolute_simple && host == normalized_host {
                original_host.as_str()
            } else {
                host.as_str()
            };
            let (outcome, joined) = self.resolve_upstream_singleflight(upstream_host).await;
            led_upstream = !joined;
            if trace {
                steps.extend(outcome.steps.iter().cloned());
            }
            ips = outcome.ips.clone();
            source = outcome.source;
            ttl = outcome.ttl;
            upstream_failed = outcome.failed;
        }

        if !self.cfg.ipv6 {
            ips.retain(|ip| ip.is_ipv4());
        }

        if !ips.is_empty() && led_upstream {
            let _ = self
                .store_positive_cache(original_host, ips.clone(), ttl, resolution_epoch)
                .await;
        }
        RealResolution {
            source: if ips.is_empty() { "none" } else { source },
            ips,
            cached: false,
            upstream_failed,
            steps,
        }
    }

    fn spawn_optimistic_refresh(&self, host: String, epoch: u64) {
        let inserted = self
            .refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(host.clone());
        if !inserted {
            return;
        }
        let Some(resolver) = self.weak_self.upgrade() else {
            self.refreshing
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&host);
            return;
        };
        tokio::spawn(async move {
            let _cleanup = RefreshCleanup {
                refreshing: Arc::clone(&resolver.refreshing),
                host: host.clone(),
            };
            let outcome = resolver.resolve_uncached(&host).await;
            if outcome.ips.is_empty() {
                resolver
                    .refresh_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                debug!(%host, "optimistic DNS cache refresh failed; retaining stale answer");
                return;
            }
            if resolver
                .store_positive_cache(host, outcome.ips.clone(), outcome.ttl, epoch)
                .await
            {
                resolver
                    .refresh_successes_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    async fn resolve_uncached(&self, host: &str) -> Arc<UpstreamOutcome> {
        let normalized_host = normalize_name(host);
        let absolute_simple = is_absolute_simple_name(host);
        let lookup = self.host_lookup(host);
        if let HostLookup::Script { name, script } = &lookup
            && let Some(runtime) = self
                .outbound
                .as_ref()
                .and_then(|outbound| outbound.router.current_script_runtime())
        {
            match runtime.run_dns(script, name).await {
                Ok(Some(result)) => {
                    if let Some(addresses) = result.addresses {
                        return Arc::new(UpstreamOutcome {
                            ips: addresses,
                            ttl: result.ttl,
                            source: "script",
                            failed: false,
                            steps: Vec::new(),
                        });
                    }
                    if let Some(servers) = result.servers {
                        let endpoints = servers
                            .into_iter()
                            .filter_map(|server| {
                                parse_host_resolvers(&server)
                                    .and_then(|items| items.into_iter().next())
                            })
                            .collect::<Vec<_>>();
                        if !endpoints.is_empty() {
                            let (found, _) = self.query_host_resolvers(&endpoints, name).await;
                            if let Some(found) = found {
                                return Arc::new(UpstreamOutcome {
                                    ips: found.ips,
                                    ttl: found.ttl.or(result.ttl),
                                    source: "script-server",
                                    failed: false,
                                    steps: Vec::new(),
                                });
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(script = %script, error = %error, "DNS script failed");
                }
            }
        }
        let mut ips = match lookup {
            HostLookup::Addresses { addresses, .. } => addresses.to_vec(),
            _ => Vec::new(),
        };
        let lookup_name = match &lookup {
            HostLookup::None { name }
            | HostLookup::Addresses { name, .. }
            | HostLookup::Resolvers { name, .. }
            | HostLookup::Script { name, .. } => name.as_str(),
            HostLookup::Invalid => {
                return Arc::new(UpstreamOutcome {
                    ips: Vec::new(),
                    ttl: None,
                    source: "none",
                    failed: false,
                    steps: Vec::new(),
                });
            }
        };
        if ips.is_empty() && self.cfg.read_etc_hosts {
            ips = lookup_etc_hosts(lookup_name).await;
        }
        if !self.cfg.ipv6 {
            ips.retain(IpAddr::is_ipv4);
        }
        if !ips.is_empty() {
            return Arc::new(UpstreamOutcome {
                ips,
                ttl: None,
                source: "static-host",
                failed: false,
                steps: Vec::new(),
            });
        }
        let query_name = if absolute_simple && lookup_name == normalized_host {
            host
        } else {
            lookup_name
        };
        self.resolve_upstream_singleflight(query_name).await.0
    }

    async fn store_positive_cache(
        &self,
        host: String,
        ips: Vec<IpAddr>,
        ttl: Option<Duration>,
        epoch: u64,
    ) -> bool {
        let mut cache = self.cache.write().await;
        if self.cache_epoch.load(Ordering::Acquire) != epoch {
            return false;
        }
        let now = Instant::now();
        let ttl = ttl.unwrap_or(DEFAULT_TTL);
        let mut eviction = self
            .cache_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        insert_cache_entry(
            &mut cache,
            &mut eviction,
            host,
            CacheEntry {
                ips,
                expires: now + ttl,
                last_access: AtomicU64::new(self.cache_clock.fetch_add(1, Ordering::Relaxed)),
            },
            MAX_DNS_CACHE_ENTRIES,
        );
        true
    }

    /// Join or lead an in-flight upstream resolution for `host`. Returns the
    /// shared outcome and whether this caller joined an existing flight.
    async fn resolve_upstream_singleflight(&self, host: &str) -> (Arc<UpstreamOutcome>, bool) {
        enum Role {
            Lead(
                tokio::sync::watch::Sender<Option<Arc<UpstreamOutcome>>>,
                u64,
                tokio::sync::OwnedSemaphorePermit,
            ),
            Join(InflightSlot, u64),
        }

        'retry: loop {
            let existing = self
                .inflight
                .lock()
                .await
                .get(host)
                .map(|entry| (entry.slot.clone(), entry.id));
            let role = if let Some((slot, id)) = existing {
                Role::Join(slot, id)
            } else {
                let permit = Arc::clone(&self.inflight_permits)
                    .acquire_owned()
                    .await
                    .expect("DNS inflight semaphore remains open");
                let mut inflight = self.inflight.lock().await;
                if let Some(entry) = inflight.get(host) {
                    Role::Join(entry.slot.clone(), entry.id)
                } else {
                    let (sender, receiver) = tokio::sync::watch::channel(None);
                    let id = self.flight_ids.fetch_add(1, Ordering::Relaxed) + 1;
                    inflight.insert(host.to_string(), InflightEntry { slot: receiver, id });
                    Role::Lead(sender, id, permit)
                }
            };
            match role {
                Role::Lead(sender, id, _permit) => {
                    // Cancellation path only: if the leading future is dropped
                    // mid-chain the guard removes the stale entry (id-checked so
                    // it never evicts a successor flight). On completion the
                    // removal below is synchronous and the guard is disarmed.
                    let mut cleanup = Some(InflightCleanup {
                        inflight: Arc::clone(&self.inflight),
                        host: host.to_string(),
                        id,
                    });
                    let outcome = self.run_upstream_chain(host).await;
                    {
                        let mut inflight = self.inflight.lock().await;
                        if inflight.get(host).is_some_and(|entry| entry.id == id) {
                            inflight.remove(host);
                        }
                    }
                    cleanup.take();
                    let _ = sender.send(Some(Arc::clone(&outcome)));
                    return (outcome, false);
                }
                Role::Join(mut receiver, id) => loop {
                    if let Some(outcome) = receiver.borrow_and_update().clone() {
                        return (outcome, true);
                    }
                    // A leader dropped without publishing (e.g. resolver
                    // shutdown or panic). Remove only that stale generation,
                    // then retry normal admission and leader election so this
                    // recovery path cannot bypass the distinct-flight limit.
                    if receiver.changed().await.is_err() {
                        let mut inflight = self.inflight.lock().await;
                        if inflight.get(host).is_some_and(|entry| entry.id == id) {
                            inflight.remove(host);
                        }
                        drop(inflight);
                        continue 'retry;
                    }
                },
            }
        }
    }

    async fn run_upstream_chain(&self, host: &str) -> Arc<UpstreamOutcome> {
        self.run_upstream_chain_inner(host, true).await
    }

    /// Runs the upstream ladder once, racing the servers of each tier. Steps
    /// are always recorded so the outcome can be shared via singleflight.
    async fn run_upstream_chain_inner(
        &self,
        host: &str,
        apply_host_mapping: bool,
    ) -> Arc<UpstreamOutcome> {
        let mut steps = Vec::new();
        let mut ips = Vec::new();
        let mut ttl = None;
        let mut source = "none";
        let mut upstream_failed = false;

        // Per-domain DNS from the first matching [Host] item. Legacy
        // programmatic configs without ordered mappings retain suffix lookup.
        let started = Instant::now();
        let mapped_resolvers = if apply_host_mapping {
            match self.host_lookup(host) {
                HostLookup::Resolvers { resolvers, .. } => Some(resolvers),
                HostLookup::None { .. }
                | HostLookup::Addresses { .. }
                | HostLookup::Script { .. }
                | HostLookup::Invalid => None,
            }
        } else {
            None
        };
        let normalized_host = normalize_name(host);
        let legacy_servers = (apply_host_mapping && self.cfg.host_mappings.is_empty())
            .then(|| domain_servers_for(&self.cfg.domain_servers, &normalized_host))
            .flatten();
        if let Some(resolvers) = mapped_resolvers {
            let (found, failed) = self.query_host_resolvers(resolvers, host).await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                ttl = found.ttl;
                source = "domain-server";
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
                } else {
                    "miss"
                },
                started,
            );
        } else if let Some(servers) = legacy_servers {
            let (found, failed) = race_first_nonempty(
                servers
                    .iter()
                    .map(|server| query_udp(*server, host, self.cfg.ipv6)),
            )
            .await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                ttl = found.ttl;
                source = "domain-server";
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
                } else {
                    "miss"
                },
                started,
            );
        } else {
            record_dns_step(&mut steps, true, "domain-server", "skipped", started);
        }

        // Unqualified names need the system search domain, while `.local`
        // needs the system resolver library so NSS/mDNS integrations remain
        // available. An explicit `[Host] server:` mapping above still wins.
        // This tier is authoritative: local names must not leak to public or
        // dedicated upstreams when the system lookup fails.
        let started = Instant::now();
        let special_system = ips.is_empty()
            && mapped_resolvers.is_none()
            && legacy_servers.is_none()
            && uses_system_hostname_resolver(host);
        if special_system {
            upstream_failed = match query_system_addresses(host, self.cfg.ipv6).await {
                Ok(found) => {
                    ips = found.ips;
                    ttl = found.ttl;
                    if !ips.is_empty() {
                        source = "system-special";
                    }
                    record_dns_step(
                        &mut steps,
                        true,
                        "system-special",
                        if ips.is_empty() { "miss" } else { "success" },
                        started,
                    );
                    false
                }
                Err(_) => {
                    record_dns_step(&mut steps, true, "system-special", "failed", started);
                    true
                }
            };
            return Arc::new(UpstreamOutcome {
                ips,
                ttl,
                source,
                failed: upstream_failed,
                steps,
            });
        }
        record_dns_step(&mut steps, true, "system-special", "skipped", started);

        // Dedicated TCP/encrypted DNS first when configured.
        let started = Instant::now();
        if ips.is_empty() {
            if !self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "encrypted", "skipped", started);
            } else if self.cfg.encrypted.is_empty() {
                record_dns_step(&mut steps, true, "encrypted", "unavailable", started);
                upstream_failed = true;
            } else {
                let (found, failed) = race_first_nonempty(
                    self.cfg
                        .encrypted
                        .iter()
                        .map(|upstream| self.query_encrypted(upstream, host)),
                )
                .await;
                upstream_failed = failed;
                if let Some(found) = found {
                    ips = found.ips;
                    ttl = found.ttl;
                    source = "encrypted";
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "encrypted",
                    if !ips.is_empty() {
                        "success"
                    } else if failed {
                        "failed"
                    } else {
                        "miss"
                    },
                    started,
                );
            }
        } else {
            record_dns_step(&mut steps, true, "encrypted", "skipped", started);
        }

        // Global UDP DNS is bootstrap-only once a dedicated upstream is configured.
        // A per-domain `[Host] server:` entry above remains an explicit override.
        let started = Instant::now();
        if ips.is_empty() {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "plain", "blocked-encrypted", started);
            } else if self.cfg.servers.is_empty() {
                record_dns_step(&mut steps, true, "plain", "skipped", started);
            } else {
                let (found, failed) = race_first_nonempty(
                    self.cfg
                        .servers
                        .iter()
                        .map(|server| query_udp(*server, host, self.cfg.ipv6)),
                )
                .await;
                upstream_failed = failed;
                if let Some(found) = found {
                    ips = found.ips;
                    ttl = found.ttl;
                    source = "plain";
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "plain",
                    if !ips.is_empty() {
                        "success"
                    } else if failed {
                        "failed"
                    } else {
                        "miss"
                    },
                    started,
                );
            }
        } else {
            record_dns_step(&mut steps, true, "plain", "skipped", started);
        }

        // The system resolver follows the same fail-closed rule. It may still
        // bootstrap a dedicated endpoint inside
        // `bootstrap_endpoint_addresses`.
        let started = Instant::now();
        if ips.is_empty() {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "system", "blocked-encrypted", started);
            } else if !self.cfg.use_system_resolvers {
                record_dns_step(&mut steps, true, "system", "unconfigured", started);
            } else {
                match query_system_addresses(host, self.cfg.ipv6).await {
                    Ok(found) => {
                        upstream_failed = false;
                        ips = found.ips;
                        ttl = found.ttl;
                        if !ips.is_empty() {
                            source = "system";
                        }
                        record_dns_step(
                            &mut steps,
                            true,
                            "system",
                            if ips.is_empty() { "miss" } else { "success" },
                            started,
                        );
                    }
                    Err(_) => {
                        upstream_failed = true;
                        record_dns_step(&mut steps, true, "system", "failed", started);
                    }
                }
            }
        } else {
            record_dns_step(&mut steps, true, "system", "skipped", started);
        }

        // A failed-server endpoint is an explicit last resort for the normal
        // resolver chain. Dedicated encrypted DNS remains fail closed: its
        // failure must never leak the query to a plain fallback endpoint.
        let started = Instant::now();
        if !ips.is_empty() {
            record_dns_step(&mut steps, true, "failed-server", "skipped", started);
        } else if self.encrypted_dns_enabled() {
            record_dns_step(
                &mut steps,
                true,
                "failed-server",
                "blocked-encrypted",
                started,
            );
        } else if self.cfg.failed_servers.is_empty() {
            record_dns_step(&mut steps, true, "failed-server", "unconfigured", started);
        } else {
            let (found, failed) = race_first_nonempty(
                self.cfg
                    .failed_servers
                    .iter()
                    .map(|server| self.query_failed_server(server, host)),
            )
            .await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                ttl = found.ttl;
                source = "failed-server";
            }
            record_dns_step(
                &mut steps,
                true,
                "failed-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
                } else {
                    "miss"
                },
                started,
            );
        }

        Arc::new(UpstreamOutcome {
            ips,
            ttl,
            source,
            failed: upstream_failed,
            steps,
        })
    }

    async fn query_failed_server(
        &self,
        upstream: &DnsFallbackUpstream,
        host: &str,
    ) -> Result<AddressAnswer> {
        match upstream {
            DnsFallbackUpstream::Udp(server) => query_udp(*server, host, self.cfg.ipv6).await,
            DnsFallbackUpstream::Tcp { host: server, port } => {
                let query_v4 = build_query(host, 1)?;
                if !self.cfg.ipv6 {
                    return self
                        .tcp_exchange_direct(server, *port, &query_v4)
                        .await
                        .and_then(|response| parse_answers(&response, 1));
                }
                let query_v6 = build_query(host, 28)?;
                query_address_families(
                    async {
                        self.tcp_exchange_direct(server, *port, &query_v4)
                            .await
                            .and_then(|response| parse_answers(&response, 1))
                    },
                    async {
                        self.tcp_exchange_direct(server, *port, &query_v6)
                            .await
                            .and_then(|response| parse_answers(&response, 28))
                    },
                )
                .await
            }
        }
    }

    async fn query_host_resolvers(
        &self,
        resolvers: &[HostResolverEndpoint],
        host: &str,
    ) -> (Option<AddressAnswer>, bool) {
        race_first_nonempty(resolvers.iter().map(|resolver| async move {
            match resolver {
                HostResolverEndpoint::Plain(server) => {
                    query_udp(*server, host, self.cfg.ipv6).await
                }
                HostResolverEndpoint::Encrypted(upstream) => {
                    self.query_encrypted(upstream, host).await
                }
                HostResolverEndpoint::System if self.cfg.fake_ip_enabled => {
                    let servers = system_dns_servers()?;
                    race_first_nonempty(
                        servers
                            .into_iter()
                            .map(|server| query_udp(server, host, self.cfg.ipv6)),
                    )
                    .await
                    .0
                    .context("system DNS servers returned no addresses")
                }
                HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {
                    query_system_addresses(host, self.cfg.ipv6).await
                }
            }
        }))
        .await
    }

    async fn query_encrypted(&self, up: &EncryptedUpstream, name: &str) -> Result<AddressAnswer> {
        let q = build_query(name, 1)?;
        if !self.cfg.ipv6 {
            return self.exchange_validated(up, &q, 1).await;
        }
        let q6 = build_query(name, 28)?;
        query_address_families(
            self.exchange_validated(up, &q, 1),
            self.exchange_validated(up, &q6, 28),
        )
        .await
    }

    async fn exchange_validated(
        &self,
        up: &EncryptedUpstream,
        query: &[u8],
        qtype: u16,
    ) -> Result<AddressAnswer> {
        let resp = self.exchange_encrypted(up, query).await?;
        validate_dns_response(query, &resp)?;
        parse_answers(&resp, qtype)
    }

    async fn exchange_encrypted(&self, up: &EncryptedUpstream, query: &[u8]) -> Result<Vec<u8>> {
        if self.cfg.follow_outbound {
            return self.exchange_encrypted_via_outbound(up, query).await;
        }
        match up {
            EncryptedUpstream::Tcp { host, port } => {
                self.tcp_exchange_direct(host, *port, query).await
            }
            EncryptedUpstream::Doh { url } => {
                let safe_url = redact_dns_endpoint(url);
                let http = self.http.load_full();
                let mut resp = http
                    .post(url)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(query.to_vec())
                    .send()
                    .await
                    .with_context(|| format!("DoH POST {safe_url}"))?;
                if !resp.status().is_success() {
                    bail!("DoH status {}", resp.status());
                }
                if resp
                    .content_length()
                    .is_some_and(|length| length > MAX_DNS_MESSAGE_SIZE as u64)
                {
                    bail!("dns-over-https response exceeds wire message limit");
                }
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await? {
                    append_dns_response_chunk(&mut body, &chunk)?;
                }
                Ok(body)
            }
            EncryptedUpstream::Doh3 { url } => {
                tokio::time::timeout(QUERY_TIMEOUT, self.doh3_exchange_direct(url, query))
                    .await
                    .context("DoH3 exchange timed out")?
            }
            EncryptedUpstream::Dot { addr, sni } => {
                let resolved_addresses = if addr.ip().is_unspecified() {
                    self.bootstrap_endpoint_addresses(sni, addr.port()).await
                } else {
                    ResolvedAddresses::resolved([addr.ip()])
                };
                query_dot_endpoint(
                    &self.dot_pool,
                    sni,
                    addr.port(),
                    sni,
                    query,
                    self.cfg.skip_cert_verify,
                    DialOptions {
                        ipv6: self.cfg.ipv6,
                        read_etc_hosts: self.cfg.read_etc_hosts,
                        timeout: QUERY_TIMEOUT,
                        ..DialOptions::default()
                    },
                    resolved_addresses,
                )
                .await
            }
            EncryptedUpstream::Doq { host, port } => {
                tokio::time::timeout(QUERY_TIMEOUT, self.doq_exchange_direct(host, *port, query))
                    .await
                    .context("DoQ exchange timed out")?
            }
        }
    }

    async fn exchange_encrypted_via_outbound(
        &self,
        upstream: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let exchange = async {
            match upstream {
                EncryptedUpstream::Tcp { host, port } => {
                    self.tcp_exchange_pooled_over_outbound(host, *port, query)
                        .await
                }
                EncryptedUpstream::Doh { url } => {
                    let url = reqwest::Url::parse(url).context("parse DoH URL")?;
                    let scheme = url.scheme();
                    if !matches!(scheme, "http" | "https") {
                        bail!("unsupported DoH URL scheme `{scheme}`");
                    }
                    self.doh_exchange_pooled(&url, query).await
                }
                EncryptedUpstream::Doh3 { url } => {
                    self.doh3_exchange_pooled_over_outbound(url, query).await
                }
                EncryptedUpstream::Dot { addr, sni } => {
                    self.dot_exchange_pooled_over_outbound(*addr, sni, query)
                        .await
                }
                EncryptedUpstream::Doq { host, port } => {
                    self.doq_exchange_pooled_over_outbound(host, *port, query)
                        .await
                }
            }
        };
        tokio::time::timeout(QUERY_TIMEOUT, exchange)
            .await
            .context("encrypted DNS outbound exchange timed out")?
    }

    async fn try_pooled_doh_exchange(
        &self,
        url: &reqwest::Url,
        query: &[u8],
        key: &str,
        policy: &str,
        generation: u64,
    ) -> Option<Result<Vec<u8>>> {
        if let Some(sender) = self.outbound_dns_pool.share_doh(key, policy, generation) {
            let attempt = async {
                let request = build_doh_request(url, DohHttpProtocol::Http2, query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((_sender, response))) => return Some(parse_doh_body(response).await),
                Ok(Err(error)) => {
                    self.outbound_dns_pool.discard_doh(key, policy, generation);
                    debug!(%error, "shared DoH HTTP/2 request failed; redialing");
                }
                Err(_) => {
                    self.outbound_dns_pool.discard_doh(key, policy, generation);
                    debug!("shared DoH HTTP/2 request stalled; redialing");
                }
            }
        }
        if let Some(OutboundDnsConn::Doh(sender)) =
            self.outbound_dns_pool.take(key, policy, generation)
            && !sender.is_closed()
        {
            let attempt = async {
                let request = build_doh_request(url, sender.protocol(), query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((sender, response))) => {
                    let parsed = parse_doh_body(response).await;
                    if parsed.is_ok() {
                        self.outbound_dns_pool.put(
                            key.to_string(),
                            OutboundDnsConn::Doh(sender),
                            policy.to_string(),
                            generation,
                        );
                    }
                    return Some(parsed);
                }
                Ok(Err(error)) => debug!(%error, "pooled DoH outbound request failed; redialing"),
                Err(_) => debug!("pooled DoH outbound request stalled; redialing"),
            }
        }
        None
    }

    async fn doh_exchange_pooled(&self, url: &reqwest::Url, query: &[u8]) -> Result<Vec<u8>> {
        let host = url.host_str().context("DoH URL has no host")?;
        let port = url.port_or_known_default().context("DoH URL has no port")?;
        // Pool lookup uses the bootstrap-free route; the plaintext bootstrap
        // query is only paid on a miss. Entries are validated against the
        // policy and its group generation so routing or member changes do
        // not reuse connections dialed through the old outbound.
        let lookup =
            self.route_encrypted_endpoint_unresolved(host, port, "DOH", Some(url.as_str()))?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("doh:{url}");
        if let Some(result) = self
            .try_pooled_doh_exchange(url, query, &key, &lookup.policy, generation)
            .await
        {
            return result;
        }
        let dial_lock = self.outbound_dns_pool.doh_dial_lock(&key);
        let _dial_guard = dial_lock.lock().await;
        let lookup =
            self.route_encrypted_endpoint_unresolved(host, port, "DOH", Some(url.as_str()))?;
        let generation = self.policy_generation_of(&lookup.policy);
        if let Some(result) = self
            .try_pooled_doh_exchange(url, query, &key, &lookup.policy, generation)
            .await
        {
            return result;
        }
        let route = self
            .route_encrypted_endpoint(host, port, "DOH", Some(url.as_str()))
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let stream = self.dial_encrypted_route(host, port, &route).await?;
        let (sender, protocol) =
            doh_handshake_over_stream(stream, url, self.cfg.skip_cert_verify).await?;
        let request = build_doh_request(url, protocol, query)?;
        let (sender, response) = send_doh_request(sender, request).await?;
        let parsed = parse_doh_body(response).await;
        if parsed.is_ok() {
            self.outbound_dns_pool
                .put(key, OutboundDnsConn::Doh(sender), route.policy, generation);
        }
        parsed
    }

    async fn tcp_exchange_pooled_over_outbound(
        &self,
        host: &str,
        port: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let lookup = self.route_encrypted_endpoint_unresolved(host, port, "DNS", None)?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("tcp:{host}:{port}");
        if let Some(OutboundDnsConn::Tcp(mut stream)) =
            self.outbound_dns_pool
                .take(&key, &lookup.policy, generation)
        {
            match tokio::time::timeout(
                DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                dns_tcp_exchange(&mut stream, query),
            )
            .await
            {
                Ok(Ok(response)) => {
                    self.outbound_dns_pool.put(
                        key,
                        OutboundDnsConn::Tcp(stream),
                        lookup.policy,
                        generation,
                    );
                    return Ok(response);
                }
                Ok(Err(error)) => {
                    debug!(%error, "pooled DNS-over-TCP outbound exchange failed; redialing")
                }
                Err(_) => debug!("pooled DNS-over-TCP outbound exchange stalled; redialing"),
            }
        }
        let route = self
            .route_encrypted_endpoint(host, port, "DNS", None)
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let mut stream = self.dial_encrypted_route(host, port, &route).await?;
        let response = dns_tcp_exchange(&mut stream, query).await?;
        self.outbound_dns_pool
            .put(key, OutboundDnsConn::Tcp(stream), route.policy, generation);
        Ok(response)
    }

    async fn tcp_exchange_direct(&self, host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>> {
        let key = (normalize_name(host), port);
        let result = tokio::time::timeout(QUERY_TIMEOUT, async {
            if let Some(mut stream) = self.tcp_pool.take(&key) {
                match tokio::time::timeout(
                    DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                    dns_tcp_exchange(&mut stream, query),
                )
                .await
                {
                    Ok(Ok(response)) => {
                        self.tcp_pool.put(key.clone(), stream);
                        return Ok(response);
                    }
                    Ok(Err(error)) => {
                        debug!(%error, "pooled DNS-over-TCP connection failed; reconnecting")
                    }
                    Err(_) => debug!("pooled DNS-over-TCP connection stalled; reconnecting"),
                }
            }
            let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
            let stream = tcp_connect_with_addresses(
                host,
                port,
                DialOptions {
                    ipv6: self.cfg.ipv6,
                    read_etc_hosts: self.cfg.read_etc_hosts,
                    timeout: QUERY_TIMEOUT,
                    ..DialOptions::default()
                },
                resolved_addresses,
            )
            .await
            .with_context(|| format!("DNS-over-TCP connect {host}:{port}"))?;
            let mut stream = stream;
            let response = dns_tcp_exchange(&mut stream, query).await?;
            self.tcp_pool.put(key, stream);
            Ok(response)
        })
        .await;
        match result {
            Ok(inner) => inner,
            Err(_) => bail!("DNS-over-TCP query to {host}:{port} timed out"),
        }
    }

    async fn dot_exchange_pooled_over_outbound(
        &self,
        addr: SocketAddr,
        sni: &str,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let host = if addr.ip().is_unspecified() {
            sni.to_string()
        } else {
            addr.ip().to_string()
        };
        // Pool lookup stays bootstrap-free; see doh_exchange_pooled.
        let lookup = self.route_encrypted_endpoint_unresolved(&host, addr.port(), "DOT", None)?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("dot:{addr}:{sni}");
        if let Some(OutboundDnsConn::Dot(mut tls)) =
            self.outbound_dns_pool
                .take(&key, &lookup.policy, generation)
        {
            let result = {
                let exchange = dns_tcp_exchange(&mut tls, query);
                tokio::pin!(exchange);
                tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, exchange).await
            };
            match result {
                Ok(Ok(response)) => {
                    self.outbound_dns_pool.put(
                        key,
                        OutboundDnsConn::Dot(tls),
                        lookup.policy,
                        generation,
                    );
                    return Ok(response);
                }
                Ok(Err(error)) => {
                    debug!(%error, "pooled DoT outbound exchange failed; redialing")
                }
                Err(_) => debug!("pooled DoT outbound exchange stalled; redialing"),
            }
        }
        let route = self
            .route_encrypted_endpoint(&host, addr.port(), "DOT", None)
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let stream = self
            .dial_encrypted_route(&host, addr.port(), &route)
            .await?;
        let mut tls = crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured(
            stream,
            sni,
            None,
            self.cfg.skip_cert_verify,
            None,
            &[],
            None,
        )
        .await
        .context("DoT handshake over outbound policy")?;
        let response = dns_tcp_exchange(&mut tls, query).await?;
        self.outbound_dns_pool
            .put(key, OutboundDnsConn::Dot(tls), route.policy, generation);
        Ok(response)
    }

    async fn doh3_exchange_direct(&self, raw_url: &str, query: &[u8]) -> Result<Vec<u8>> {
        let url = parse_doh3_url(raw_url)?;
        let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
        let port = url.port().unwrap_or(443);
        let key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Direct,
        };
        self.doh3_exchange_cached(key, &url, query, || async {
            let resolved_addresses = self.bootstrap_endpoint_addresses(&host, port).await;
            connect_doh3_direct(&host, port, self.cfg.skip_cert_verify, resolved_addresses).await
        })
        .await
    }

    async fn doh3_exchange_pooled_over_outbound(
        &self,
        raw_url: &str,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let url = parse_doh3_url(raw_url)?;
        let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
        let port = url.port().unwrap_or(443);
        let lookup =
            self.route_encrypted_endpoint_unresolved(&host, port, "DOH3", Some(raw_url))?;
        let lookup_key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: lookup.policy.clone(),
                generation: self.policy_generation_of(&lookup.policy),
            },
        };
        if let Some((cell, session)) = self.doh3_pool.get(&lookup_key) {
            if session.connection.close_reason().is_none() {
                let guard = self
                    .doh3_pool
                    .invalidate_on_drop(lookup_key.clone(), Arc::clone(&cell));
                match doh3_exchange(&session.sender, &url, query).await {
                    Ok(response) => {
                        guard.disarm();
                        return Ok(response);
                    }
                    Err(error) => {
                        debug!(%error, "pooled DoH3 outbound exchange failed; redialing");
                    }
                }
            }
            self.doh3_pool.remove_if(&lookup_key, &cell);
        }

        let route = self
            .route_encrypted_endpoint(&host, port, "DOH3", Some(raw_url))
            .await?;
        let key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: route.policy.clone(),
                generation: self.policy_generation_of(&route.policy),
            },
        };
        self.doh3_exchange_cached(key, &url, query, || {
            self.connect_doh3_via_outbound(&host, port, &route)
        })
        .await
    }

    async fn doh3_exchange_cached<F, Fut>(
        &self,
        key: Doh3SessionKey,
        url: &reqwest::Url,
        query: &[u8],
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<Doh3Session>>>,
    {
        for attempt in 0..2 {
            let cached = self
                .doh3_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session) = if let Some(cached) = cached {
                cached
            } else {
                if let Some((cell, _)) = self.doh3_pool.get(&key) {
                    self.doh3_pool.remove_if(&key, &cell);
                }
                self.doh3_pool
                    .get_or_try_init(key.clone(), &connect)
                    .await?
            };
            let guard = self
                .doh3_pool
                .invalidate_on_drop(key.clone(), Arc::clone(&cell));
            match doh3_exchange(&session.sender, url, query).await {
                Ok(response) => {
                    guard.disarm();
                    return Ok(response);
                }
                Err(error) if attempt == 0 => {
                    debug!(%error, "DoH3 exchange failed; replacing session once");
                }
                Err(error) => {
                    return Err(error);
                }
            }
        }
        unreachable!("DoH3 retry loop always returns")
    }

    async fn connect_doh3_via_outbound(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<Arc<Doh3Session>> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        let addresses = route
            .resolved_addresses
            .addresses()
            .context("DoH3 endpoint has no resolved addresses")?;
        if addresses.is_empty() {
            bail!("DoH3 endpoint {host}:{port} resolved to no usable addresses");
        }

        let mut last_error = None;
        for address in addresses {
            let peer = SocketAddr::new(*address, port);
            let datagram = match open_policy_datagram(
                &outbound.engine,
                &route.policy,
                host,
                Vec::new(),
                DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                DialOptions {
                    ipv6: self.cfg.ipv6,
                    read_etc_hosts: self.cfg.read_etc_hosts,
                    timeout: QUERY_TIMEOUT,
                    ..DialOptions::default()
                },
                None,
            )
            .await
            {
                Ok(datagram) => datagram,
                Err(error) => {
                    last_error = Some(
                        error.context(format!("open DoH3 policy datagram via `{}`", route.policy)),
                    );
                    continue;
                }
            };
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, address.to_string(), peer);
            match connect_doh3_session(host, peer, self.cfg.skip_cert_verify, Some(socket)).await {
                Ok(session) => return Ok(Arc::new(session)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoH3 endpoint candidate was tried")))
            .with_context(|| format!("DoH3 endpoint {host}:{port} via policy `{}`", route.policy))
    }

    async fn doq_exchange_direct(&self, host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>> {
        let key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Direct,
        };
        self.doq_exchange_cached(key, query, || async {
            let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
            connect_doq_direct(host, port, self.cfg.skip_cert_verify, resolved_addresses).await
        })
        .await
    }

    async fn doq_exchange_pooled_over_outbound(
        &self,
        host: &str,
        port: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        // As with the stream pools, avoid plaintext bootstrap work while a
        // live session can be validated from the previously recorded route.
        let lookup = self.route_encrypted_endpoint_unresolved(host, port, "DOQ", None)?;
        let lookup_key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: lookup.policy.clone(),
                generation: self.policy_generation_of(&lookup.policy),
            },
        };
        if let Some((cell, session)) = self.doq_pool.get(&lookup_key) {
            if session.connection.close_reason().is_none() {
                let guard = self
                    .doq_pool
                    .invalidate_on_drop(lookup_key.clone(), Arc::clone(&cell));
                match doq_exchange(&session.connection, query).await {
                    Ok(response) => {
                        guard.disarm();
                        return Ok(response);
                    }
                    Err(error) => {
                        debug!(%error, "pooled DoQ outbound exchange failed; redialing");
                    }
                }
            }
            self.doq_pool.remove_if(&lookup_key, &cell);
        }

        let route = self
            .route_encrypted_endpoint(host, port, "DOQ", None)
            .await?;
        let key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: route.policy.clone(),
                generation: self.policy_generation_of(&route.policy),
            },
        };
        self.doq_exchange_cached(key, query, || {
            self.connect_doq_via_outbound(host, port, &route)
        })
        .await
    }

    async fn doq_exchange_cached<F, Fut>(
        &self,
        key: DoqSessionKey,
        query: &[u8],
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<DoqSession>>>,
    {
        for attempt in 0..2 {
            let cached = self
                .doq_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session) = if let Some(cached) = cached {
                cached
            } else {
                if let Some((cell, _)) = self.doq_pool.get(&key) {
                    self.doq_pool.remove_if(&key, &cell);
                }
                self.doq_pool.get_or_try_init(key.clone(), &connect).await?
            };
            let guard = self
                .doq_pool
                .invalidate_on_drop(key.clone(), Arc::clone(&cell));
            match doq_exchange(&session.connection, query).await {
                Ok(response) => {
                    guard.disarm();
                    return Ok(response);
                }
                Err(error) if attempt == 0 => {
                    debug!(%error, "DoQ exchange failed; replacing session once");
                }
                Err(error) => {
                    return Err(error);
                }
            }
        }
        unreachable!("DoQ retry loop always returns")
    }

    async fn connect_doq_via_outbound(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<Arc<DoqSession>> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        let addresses = route
            .resolved_addresses
            .addresses()
            .context("DoQ endpoint has no resolved addresses")?;
        if addresses.is_empty() {
            bail!("DoQ endpoint {host}:{port} resolved to no usable addresses");
        }

        let mut last_error = None;
        for address in addresses {
            let peer = SocketAddr::new(*address, port);
            let datagram = match open_policy_datagram(
                &outbound.engine,
                &route.policy,
                host,
                Vec::new(),
                DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                DialOptions {
                    ipv6: self.cfg.ipv6,
                    read_etc_hosts: self.cfg.read_etc_hosts,
                    timeout: QUERY_TIMEOUT,
                    ..DialOptions::default()
                },
                None,
            )
            .await
            {
                Ok(datagram) => datagram,
                Err(error) => {
                    last_error = Some(
                        error.context(format!("open DoQ policy datagram via `{}`", route.policy)),
                    );
                    continue;
                }
            };
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, address.to_string(), peer);
            match connect_doq_session(host, peer, self.cfg.skip_cert_verify, Some(socket)).await {
                Ok(session) => return Ok(Arc::new(session)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoQ endpoint candidate was tried")))
            .with_context(|| format!("DoQ endpoint {host}:{port} via policy `{}`", route.policy))
    }

    /// Bootstrap-free route used only to validate pool entries on lookup.
    /// Domain rules match without a resolved IP; endpoints routed by IP
    /// rules reuse the IP recorded by the last dial-time bootstrap so the
    /// lookup matches the policy the pooled connection was stored under.
    fn route_encrypted_endpoint_unresolved(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
    ) -> Result<EncryptedEndpointRoute> {
        let resolved_addresses = host.parse::<IpAddr>().ok().map_or_else(
            || {
                self.bootstrap_addresses
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&(host.to_string(), port))
                    .cloned()
                    .unwrap_or(ResolvedAddresses::Unresolved)
            },
            |ip| ResolvedAddresses::resolved([ip]),
        );
        self.match_encrypted_endpoint(host, port, protocol, url, resolved_addresses)
    }

    /// Generation of a policy's group state, used to invalidate pooled
    /// connections after member switches. Policies without group state
    /// (DIRECT and friends) report a constant.
    fn policy_generation_of(&self, policy: &str) -> u64 {
        self.outbound
            .as_ref()
            .and_then(|outbound| outbound.engine.policy_generation(policy))
            .unwrap_or(0)
    }

    /// Selects the outbound policy for an encrypted DNS endpoint.
    async fn route_encrypted_endpoint(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
    ) -> Result<EncryptedEndpointRoute> {
        let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
        if resolved_addresses
            .addresses()
            .is_some_and(|addresses| !addresses.is_empty())
        {
            self.bootstrap_addresses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert((host.to_string(), port), resolved_addresses.clone());
        }
        self.match_encrypted_endpoint(host, port, protocol, url, resolved_addresses)
    }

    fn match_encrypted_endpoint(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
        resolved_addresses: ResolvedAddresses,
    ) -> Result<EncryptedEndpointRoute> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        let resolved_ip = resolved_addresses
            .addresses()
            .and_then(|addresses| addresses.first().copied())
            .or_else(|| host.parse::<IpAddr>().ok());
        let meta = RequestMeta {
            host: host.to_string(),
            port,
            ip: resolved_ip,
            protocol: Some(protocol.to_string()),
            url: url.map(str::to_string),
            dns_failed: resolved_ip.is_none() && host.parse::<IpAddr>().is_err(),
            ..Default::default()
        };
        // Never feed this lookup back into `self`: endpoint bootstrap is the
        // only place where traditional DNS is allowed while encrypted DNS is
        // active, and passing the resolver here would recurse on IP rules.
        let route = outbound.router.match_meta_with_resolved_addresses(
            &meta,
            Some(&outbound.geoip),
            resolved_addresses,
        );
        debug!(
            endpoint = %host,
            port,
            protocol,
            policy = %route.policy,
            rule = %route.rule_type,
            "encrypted DNS outbound route selected"
        );
        Ok(EncryptedEndpointRoute {
            policy: route.policy,
            resolved_addresses: route.resolved_addresses,
        })
    }

    async fn dial_encrypted_route(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<AnyStream> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        outbound
            .engine
            .dial_with_resolution(
                &route.policy,
                host,
                port,
                route.resolved_addresses.clone(),
                None,
                None,
            )
            .await
            .with_context(|| {
                format!(
                    "encrypted DNS endpoint {host}:{port} via policy `{}`",
                    route.policy
                )
            })
    }

    async fn bootstrap_endpoint_addresses(&self, host: &str, port: u16) -> ResolvedAddresses {
        let host = normalize_name(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ResolvedAddresses::resolved((self.cfg.ipv6 || ip.is_ipv4()).then_some(ip));
        }
        if let Some(ips) = self.cfg.static_hosts.get(&host)
            && let Some(addresses) = usable_endpoint_addresses(ips.iter().copied(), self.cfg.ipv6)
        {
            return addresses;
        }
        if self.cfg.read_etc_hosts
            && let Some(addresses) =
                usable_endpoint_addresses(lookup_etc_hosts(&host).await, self.cfg.ipv6)
        {
            return addresses;
        }
        if let Some(servers) = domain_servers_for(&self.cfg.domain_servers, &host)
            && let Some(addresses) =
                query_endpoint_address_tier(servers.iter().copied(), &host, self.cfg.ipv6).await
        {
            return addresses;
        }
        if let Some(addresses) =
            query_endpoint_address_tier(self.cfg.servers.iter().copied(), &host, self.cfg.ipv6)
                .await
        {
            return addresses;
        }
        let addresses = tokio::net::lookup_host((host.as_str(), port))
            .await
            .ok()
            .and_then(|addresses| {
                usable_endpoint_addresses(addresses.map(|address| address.ip()), self.cfg.ipv6)
            });
        addresses.unwrap_or_else(|| ResolvedAddresses::resolved(std::iter::empty()))
    }
}

fn choose_local_proxy_address(
    addresses: &[IpAddr],
    ipv6: bool,
    mut sample_index: impl FnMut(usize) -> usize,
) -> Option<IpAddr> {
    let usable = addresses
        .iter()
        .copied()
        .filter(|address| ipv6 || address.is_ipv4())
        .collect::<Vec<_>>();
    if usable.is_empty() {
        return None;
    }
    let index = sample_index(usable.len());
    debug_assert!(index < usable.len(), "random index must be in bounds");
    usable.get(index).copied()
}

fn usable_endpoint_addresses(
    addresses: impl IntoIterator<Item = IpAddr>,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    let addresses = ResolvedAddresses::resolved(
        addresses
            .into_iter()
            .filter(|address| ipv6_enabled || address.is_ipv4()),
    );
    addresses
        .addresses()
        .is_some_and(|addresses| !addresses.is_empty())
        .then_some(addresses)
}

async fn query_endpoint_addresses(
    server: SocketAddr,
    host: &str,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    query_udp(server, host, ipv6_enabled)
        .await
        .ok()
        .and_then(|answer| usable_endpoint_addresses(answer.ips, ipv6_enabled))
}

async fn query_endpoint_address_tier(
    servers: impl IntoIterator<Item = SocketAddr>,
    host: &str,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    use futures_util::{StreamExt, stream::FuturesUnordered};

    let mut attempts = servers
        .into_iter()
        .map(|server| query_endpoint_addresses(server, host, ipv6_enabled))
        .collect::<FuturesUnordered<_>>();
    while let Some(addresses) = attempts.next().await {
        if addresses.is_some() {
            return addresses;
        }
    }
    None
}

#[cfg(test)]
mod endpoint_bootstrap_race_tests {
    use super::query_endpoint_address_tier;
    use std::{net::IpAddr, time::Duration};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn same_tier_returns_fast_server_without_waiting_for_silent_peer() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working_address = working.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = working.recv_from(&mut query).await.unwrap();
            let mut response = query[..length].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response[8..12].fill(0);
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);
            working.send_to(&response, peer).await.unwrap();
        });

        let resolved = tokio::time::timeout(
            Duration::from_secs(1),
            query_endpoint_address_tier(
                [silent.local_addr().unwrap(), working_address],
                "race.example",
                false,
            ),
        )
        .await
        .expect("fast same-tier server must win")
        .expect("working server returns an address");
        assert_eq!(
            resolved.addresses().unwrap(),
            &["203.0.113.9".parse::<IpAddr>().unwrap()]
        );

        server.await.unwrap();
        drop(silent);
    }
}

/// Handshakes a DoH connection and returns the reusable request sender.
async fn doh_handshake_over_stream(
    stream: AnyStream,
    url: &reqwest::Url,
    skip_cert_verify: bool,
) -> Result<(DohSender, DohHttpProtocol)> {
    let host = url.host_str().context("DoH URL has no host")?;
    let (stream, protocol) = if url.scheme() == "https" {
        wrap_doh_tls(stream, host, skip_cert_verify).await?
    } else {
        (stream, DohHttpProtocol::Http1)
    };
    let sender = match protocol {
        DohHttpProtocol::Http1 => {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .context("start DoH HTTP/1.1 connection")?;
            tokio::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/1.1 connection ended with an error");
                }
            });
            DohSender::Http1(sender)
        }
        DohHttpProtocol::Http2 => {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .context("start DoH HTTP/2 connection")?;
            tokio::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/2 connection ended with an error");
                }
            });
            DohSender::Http2(sender)
        }
    };
    Ok((sender, protocol))
}

fn build_doh_request(
    url: &reqwest::Url,
    protocol: DohHttpProtocol,
    query: &[u8],
) -> Result<Request<Full<Bytes>>> {
    let host = url.host_str().context("DoH URL has no host")?;
    let port = url.port_or_known_default().context("DoH URL has no port")?;
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let host_header = format_http_host(host, port, url.scheme());
    let uri = match protocol {
        DohHttpProtocol::Http1 => path,
        DohHttpProtocol::Http2 => url.as_str().to_string(),
    };
    Request::post(uri)
        .header(hyper::header::HOST, host_header)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(query)))
        .context("build DoH request")
}

/// Sends one request and hands the (still usable) sender back to the caller
/// so pooled connections can be returned after a successful round trip.
async fn send_doh_request(
    sender: DohSender,
    request: Request<Full<Bytes>>,
) -> Result<(DohSender, hyper::Response<hyper::body::Incoming>)> {
    match sender {
        DohSender::Http1(mut sender) => {
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/1.1 request")?;
            Ok((DohSender::Http1(sender), response))
        }
        DohSender::Http2(mut sender) => {
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/2 request")?;
            Ok((DohSender::Http2(sender), response))
        }
    }
}

async fn parse_doh_body(response: hyper::Response<hyper::body::Incoming>) -> Result<Vec<u8>> {
    if !response.status().is_success() {
        bail!("DoH status {}", response.status());
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.context("read DoH response body")?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > MAX_DNS_MESSAGE_SIZE {
                bail!("DoH response exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

fn dns_http_client(skip_cert_verify: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(QUERY_TIMEOUT)
        .pool_max_idle_per_host(4);
    // Preconfigure rustls with bundled webpki roots: reqwest's default
    // rustls path loads the system CA store and fails where it does not
    // exist (slim container images).
    builder = match cached_tls_config(skip_cert_verify, true) {
        Ok(tls) => builder.use_preconfigured_tls((*tls).clone()),
        Err(_) => builder.use_rustls_tls(),
    };
    builder.build().expect("DoH HTTP client must build")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DohHttpProtocol {
    Http1,
    Http2,
}

/// Reusable DoH request sender for one pooled connection.
enum DohSender {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl DohSender {
    fn is_closed(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    /// h2 senders multiplex, so one pooled entry serves concurrent queries.
    fn protocol(&self) -> DohHttpProtocol {
        match self {
            Self::Http1(_) => DohHttpProtocol::Http1,
            Self::Http2(_) => DohHttpProtocol::Http2,
        }
    }

    fn shared_clone(&self) -> Option<Self> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(sender) => Some(Self::Http2(sender.clone())),
        }
    }
}

async fn wrap_doh_tls(
    stream: AnyStream,
    host: &str,
    skip_cert_verify: bool,
) -> Result<(AnyStream, DohHttpProtocol)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let connector = TlsConnector::from(build_doh_tls_client(skip_cert_verify)?);
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|error| anyhow::anyhow!(error))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("DoH TLS handshake to {host} over outbound policy"))?;
    let protocol = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => DohHttpProtocol::Http2,
        Some(b"http/1.1") | None => DohHttpProtocol::Http1,
        Some(protocol) => bail!(
            "DoH server negotiated unsupported ALPN `{}`",
            String::from_utf8_lossy(protocol)
        ),
    };
    Ok((AnyStream::new(tls), protocol))
}

fn format_http_host(host: &str, port: u16, scheme: &str) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if matches!((scheme, port), ("http", 80) | ("https", 443)) {
        host
    } else {
        format!("{host}:{port}")
    }
}

type DotStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type DotKey = (SocketAddr, String, bool);
type Doh3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

const DOQ_POOL_CAPACITY: usize = 128;
const DOH3_POOL_CAPACITY: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DoqSessionKey {
    host: String,
    port: u16,
    skip_cert_verify: bool,
    route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Doh3SessionKey {
    host: String,
    port: u16,
    skip_cert_verify: bool,
    route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum EncryptedQuicRouteKey {
    Direct,
    Policy { name: String, generation: u64 },
}

struct DoqSession {
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

struct Doh3Session {
    connection: quinn::Connection,
    sender: Doh3Sender,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Doh3Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct QuicClientSession {
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
}

struct PlainTcpConn {
    stream: TcpStream,
    last_used: Instant,
}

const DNS_STREAM_POOL_MAX_PER_KEY: usize = 4;
const DNS_STREAM_IDLE_MAX: Duration = Duration::from_secs(20);
const DNS_STREAM_REUSE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct PlainTcpPool {
    connections: std::sync::Mutex<HashMap<(String, u16), Vec<PlainTcpConn>>>,
}

impl PlainTcpPool {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &(String, u16)) -> Option<TcpStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(connection) = list.pop() {
            if connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(connection.stream);
            }
        }
        pool.remove(key);
        None
    }

    fn put(&self, key: (String, u16), stream: TcpStream) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|connection| connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PlainTcpConn {
                stream,
                last_used: Instant::now(),
            });
        }
    }
}

fn parse_doh3_url(raw_url: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw_url).context("parse DoH3 URL")?;
    if url.scheme() != "h3" {
        bail!("unsupported DoH3 URL scheme `{}`", url.scheme());
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("invalid DoH3 endpoint URL");
    }
    Ok(url)
}

fn doh3_https_uri(url: &reqwest::Url) -> Result<String> {
    let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
    let port = url.port().unwrap_or(443);
    let authority = format_http_host(&host, port, "https");
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    Ok(match url.query() {
        Some(query) => format!("https://{authority}{path}?{query}"),
        None => format!("https://{authority}{path}"),
    })
}

async fn connect_doh3_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
) -> Result<Arc<Doh3Session>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoH3 endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoH3 endpoint {host}:{port} resolved to no usable addresses");
    }

    let mut last_error = None;
    for address in addresses {
        let peer = SocketAddr::new(*address, port);
        match connect_doh3_session(host, peer, skip_cert_verify, None).await {
            Ok(session) => return Ok(Arc::new(session)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoH3 endpoint candidate was tried")))
        .with_context(|| format!("connect DoH3 endpoint {host}:{port}"))
}

async fn connect_doh3_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<Doh3Session> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"h3", "DoH3").await?;
    let (mut driver, sender) =
        h3::client::new(h3_quinn::Connection::new(session.connection.clone()))
            .await
            .context("initialize HTTP/3 client")?;
    let driver_task = tokio::spawn(async move {
        let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
        debug!(%error, "DoH3 connection driver stopped");
    });
    Ok(Doh3Session {
        connection: session.connection,
        sender,
        _endpoint: session.endpoint,
        driver: driver_task,
    })
}

async fn doh3_exchange(sender: &Doh3Sender, url: &reqwest::Url, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DoH3 query exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
    }
    let request = Request::post(doh3_https_uri(url)?)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(())
        .context("build DoH3 request")?;
    let mut sender = sender.clone();
    let mut stream = sender
        .send_request(request)
        .await
        .context("send DoH3 request headers")?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .context("send DoH3 request body")?;
    stream.finish().await.context("finish DoH3 request")?;

    let response = stream
        .recv_response()
        .await
        .context("receive DoH3 response headers")?;
    if !response.status().is_success() {
        bail!("DoH3 status {}", response.status());
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .context("receive DoH3 response body")?
    {
        if body.len().saturating_add(chunk.remaining()) > MAX_DNS_MESSAGE_SIZE {
            bail!("DoH3 response exceeds {MAX_DNS_MESSAGE_SIZE} bytes");
        }
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let length = bytes.len();
            chunk.advance(length);
        }
    }
    Ok(body)
}

async fn connect_doq_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
) -> Result<Arc<DoqSession>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoQ endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoQ endpoint {host}:{port} resolved to no usable addresses");
    }

    let mut last_error = None;
    for address in addresses {
        let peer = SocketAddr::new(*address, port);
        match connect_doq_session(host, peer, skip_cert_verify, None).await {
            Ok(session) => return Ok(Arc::new(session)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoQ endpoint candidate was tried")))
        .with_context(|| format!("connect DoQ endpoint {host}:{port}"))
}

async fn connect_doq_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<DoqSession> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"doq", "DoQ").await?;
    Ok(DoqSession {
        connection: session.connection,
        _endpoint: session.endpoint,
    })
}

async fn connect_quic_client(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    alpn: &[u8],
    label: &str,
) -> Result<QuicClientSession> {
    use quinn::crypto::rustls::QuicClientConfig;

    let runtime =
        quinn::default_runtime().with_context(|| format!("no async runtime for {label}"))?;
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let bind = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = std::net::UdpSocket::bind(bind)
                .with_context(|| format!("bind UDP socket for {label}"))?;
            socket.set_nonblocking(true)?;
            runtime
                .wrap_udp_socket(socket)
                .with_context(|| format!("wrap UDP socket for {label}"))?
        }
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .with_context(|| format!("create {label} endpoint"))?;
    let tls = crate::runtime::outbound::trojan::cached_tls_config_alpn(
        skip_cert_verify,
        None,
        &[alpn.to_vec()],
        None,
        false,
    )?;
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|error| anyhow::anyhow!("{label} TLS config: {error}"))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
    let connection = endpoint
        .connect(peer, server_name)
        .with_context(|| format!("set up {label} connection to {peer}"))?
        .await
        .with_context(|| format!("{label} QUIC handshake with {server_name} at {peer}"))?;
    Ok(QuicClientSession {
        connection,
        endpoint,
    })
}

async fn doq_exchange(connection: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() < 12 {
        bail!("DoQ query is too short");
    }
    let length = u16::try_from(query.len()).context("DoQ query exceeds 65535 bytes")?;
    let mut wire_query = query.to_vec();
    wire_query[0..2].fill(0);

    let (mut send, mut receive) = connection
        .open_bi()
        .await
        .context("open DoQ query stream")?;
    send.write_all(&length.to_be_bytes())
        .await
        .context("write DoQ query length")?;
    send.write_all(&wire_query)
        .await
        .context("write DoQ query")?;
    send.finish().context("finish DoQ query stream")?;

    let response_length = receive
        .read_u16()
        .await
        .context("read DoQ response length")? as usize;
    if response_length < 12 {
        bail!("DoQ response is too short");
    }
    let mut response = vec![0; response_length];
    receive
        .read_exact(&mut response)
        .await
        .context("read DoQ response")?;
    let trailing = receive
        .read_to_end(1)
        .await
        .context("read DoQ response stream finish")?;
    if !trailing.is_empty() {
        bail!("DoQ response stream contains trailing bytes");
    }
    if response[0..2] != [0, 0] {
        bail!("DoQ response transaction ID must be zero");
    }
    // The common DNS validator compares transaction IDs. DoQ owns the zero
    // ID only on its wire, so restore the caller's ID after enforcing RFC 9250.
    response[0..2].copy_from_slice(&query[0..2]);
    Ok(response)
}

struct DotConn {
    tls: DotStream,
    last_used: Instant,
}

#[derive(Default)]
struct DotPool {
    connections: std::sync::Mutex<HashMap<DotKey, Vec<DotConn>>>,
}

impl DotPool {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &DotKey) -> Option<DotStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(conn) = list.pop() {
            if conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(conn.tls);
            }
        }
        pool.remove(key);
        None
    }

    fn put(&self, key: DotKey, tls: DotStream) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|conn| conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(DotConn {
                tls,
                last_used: Instant::now(),
            });
        }
    }
}

/// Pooled encrypted-DNS connections dialed through the outbound policy.
/// Without this every cache miss would pay proxy dial + TLS + HTTP
/// handshake costs again.
enum OutboundDnsConn {
    Tcp(AnyStream),
    Dot(AnyStream),
    Doh(DohSender),
}

struct PooledOutboundDnsConn {
    conn: OutboundDnsConn,
    last_used: Instant,
    /// Outbound policy the connection was dialed through, plus that
    /// policy's generation at dial time. Entries whose policy or group
    /// state has since changed are discarded on take.
    policy: String,
    generation: u64,
}

#[derive(Default)]
struct OutboundDnsConnPool {
    connections: std::sync::Mutex<HashMap<String, Vec<PooledOutboundDnsConn>>>,
    doh_dial_locks: std::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
}

impl OutboundDnsConnPool {
    fn doh_dial_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .doh_dial_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn take(&self, key: &str, policy: &str, generation: u64) -> Option<OutboundDnsConn> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(entry) = list.pop() {
            let current = entry.policy == policy && entry.generation == generation;
            if entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX && current {
                return Some(entry.conn);
            }
            // Idle-expired, or dialed before a routing/group change.
        }
        pool.remove(key);
        None
    }

    fn share_doh(&self, key: &str, policy: &str, generation: u64) -> Option<DohSender> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (shared, empty) = {
            let list = pool.get_mut(key)?;
            list.retain(|entry| {
                entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX
                    && entry.policy == policy
                    && entry.generation == generation
            });
            let shared = list.iter_mut().rev().find_map(|entry| match &entry.conn {
                OutboundDnsConn::Doh(sender) if !sender.is_closed() => {
                    let shared = sender.shared_clone()?;
                    entry.last_used = Instant::now();
                    Some(shared)
                }
                _ => None,
            });
            (shared, list.is_empty())
        };
        if empty {
            pool.remove(key);
        }
        shared
    }

    fn discard_doh(&self, key: &str, policy: &str, generation: u64) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let empty = if let Some(list) = pool.get_mut(key) {
            list.retain(|entry| {
                !matches!(entry.conn, OutboundDnsConn::Doh(_))
                    || entry.policy != policy
                    || entry.generation != generation
            });
            list.is_empty()
        } else {
            false
        };
        if empty {
            pool.remove(key);
        }
    }

    fn put(&self, key: String, conn: OutboundDnsConn, policy: String, generation: u64) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|entry| entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PooledOutboundDnsConn {
                conn,
                last_used: Instant::now(),
                policy,
                generation,
            });
        }
    }
}

#[cfg(test)]
mod outbound_doh_pool_tests {
    use super::{DohSender, OutboundDnsConn, OutboundDnsConnPool};
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::convert::Infallible;

    #[tokio::test]
    async fn h2_sender_stays_in_pool_while_queries_share_clones() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service = service_fn(|_| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .expect("HTTP/2 handshake succeeds");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let pool = OutboundDnsConnPool::default();
        pool.put(
            "doh:test".to_string(),
            OutboundDnsConn::Doh(DohSender::Http2(sender)),
            "Proxy".to_string(),
            7,
        );

        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert_eq!(
            pool.connections
                .lock()
                .expect("pool lock")
                .get("doh:test")
                .map(Vec::len),
            Some(1)
        );

        drop(pool);
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn same_endpoint_connection_setup_is_single_flight() {
        let pool = OutboundDnsConnPool::default();
        let first = pool.doh_dial_lock("doh:test");
        let second = pool.doh_dial_lock("doh:test");
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let guard = first.lock().await;
        let waiter = tokio::spawn(second.lock_owned());

        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("setup waiter must be released")
            .expect("setup waiter task succeeds");
    }
}

async fn dot_connect(
    host: &str,
    port: u16,
    sni: &str,
    skip_cert: bool,
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<(SocketAddr, DotStream)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let tcp = tcp_connect_with_addresses(host, port, options, resolved_addresses)
        .await
        .with_context(|| format!("DoT connect {host}:{port}"))?;
    let peer = tcp.peer_addr().context("read DoT peer address")?;
    let config = build_tls_client(skip_cert)?;
    let connector = TlsConnector::from(config);
    let name =
        ServerName::try_from(sni.to_string()).map_err(|e| anyhow::anyhow!("DoT SNI: {e}"))?;
    let tls = connector
        .connect(name, tcp)
        .await
        .context("DoT handshake")?;
    Ok((peer, tls))
}

async fn dns_tcp_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).context("DNS TCP query exceeds 65535 bytes")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

#[cfg(test)]
async fn query_dot(
    pool: &DotPool,
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    skip_cert: bool,
) -> Result<Vec<u8>> {
    query_dot_endpoint(
        pool,
        &addr.ip().to_string(),
        addr.port(),
        sni,
        query,
        skip_cert,
        DialOptions {
            ipv6: addr.is_ipv6(),
            timeout: QUERY_TIMEOUT,
            ..DialOptions::default()
        },
        ResolvedAddresses::resolved([addr.ip()]),
    )
    .await
}

#[allow(clippy::too_many_arguments)] // endpoint identity, DNS wire request, and dial policy
async fn query_dot_endpoint(
    pool: &DotPool,
    host: &str,
    port: u16,
    sni: &str,
    query: &[u8],
    skip_cert: bool,
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<Vec<u8>> {
    let result = tokio::time::timeout(QUERY_TIMEOUT, async {
        if let Some(addresses) = resolved_addresses.addresses() {
            for address in addresses {
                let key = (SocketAddr::new(*address, port), sni.to_string(), skip_cert);
                if let Some(mut tls) = pool.take(&key) {
                    match tokio::time::timeout(
                        DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                        dns_tcp_exchange(&mut tls, query),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => {
                            pool.put(key, tls);
                            return Ok(resp);
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(address = %key.0, %error, "pooled DoT connection failed; reconnecting")
                        }
                        Err(_) => tracing::debug!(address = %key.0, "pooled DoT connection stalled; reconnecting"),
                    }
                }
            }
        }
        let (peer, mut tls) =
            dot_connect(host, port, sni, skip_cert, options, resolved_addresses).await?;
        let resp = dns_tcp_exchange(&mut tls, query).await?;
        let key = (peer, sni.to_string(), skip_cert);
        pool.put(key, tls);
        Ok(resp)
    })
    .await;
    match result {
        Ok(inner) => inner,
        Err(_) => bail!("DoT query to {host}:{port} timed out"),
    }
}

fn build_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, false)
}

/// DoH variant advertising h2/http1.1 over ALPN.
fn build_doh_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, true)
}

/// TLS client configs are expensive to build (root-store copy + provider
/// setup) and their inputs never change at runtime, so cache every variant.
pub(crate) fn cached_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    static PLAIN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    static PLAIN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    let slot = match (skip_cert, alpn) {
        (false, false) => &PLAIN_VERIFY,
        (true, false) => &PLAIN_SKIP,
        (false, true) => &ALPN_VERIFY,
        (true, true) => &ALPN_SKIP,
    };
    if let Some(config) = slot.get() {
        return Ok(Arc::clone(config));
    }
    let config = build_tls_config(skip_cert, alpn)?;
    Ok(Arc::clone(slot.get_or_init(|| config)))
}

fn build_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if skip_cert {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if alpn {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls_pki_types::CertificateDer<'_>,
        _i: &[rustls_pki_types::CertificateDer<'_>],
        _s: &rustls_pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// --- hijack DNS server ---

/// Owns hijack UDP/TCP abort handles; `abort()` frees binds for reload.
pub struct HijackServers {
    aborts: Vec<tokio::task::AbortHandle>,
}

impl HijackServers {
    pub(crate) fn empty() -> Self {
        Self { aborts: Vec::new() }
    }

    /// Abort all hijack listeners (safe under Arc — uses AbortHandle).
    pub fn abort(&self) {
        for a in &self.aborts {
            a.abort();
        }
    }
}

impl Drop for HijackServers {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Spawn paired UDP/TCP DNS listeners for `hijack-dns`.
pub fn spawn_hijack_servers(
    resolver: Arc<DnsResolver>,
    transparent_port: Option<u16>,
) -> HijackServers {
    let mut aborts = Vec::new();
    for bind in &resolver.cfg.hijack_binds {
        let bind = *bind;
        let transparent = transparent_port == Some(bind.port());
        let (udp, tcp, local) = match bind_hijack_pair(bind, transparent) {
            Ok(sockets) => sockets,
            Err(error) => {
                warn!(%bind, %error, "dns hijack listener exited");
                continue;
            }
        };
        info!(configured = %bind, %local, transparent, "dns hijack listening (UDP/TCP)");
        let resolver = Arc::clone(&resolver);
        let handle = tokio::spawn(async move {
            if let Err(error) = run_hijack_pair(udp, tcp, resolver, transparent).await {
                warn!(%bind, %error, "dns hijack listener exited");
            }
        });
        aborts.push(handle.abort_handle());
        // Detach join handle: lifetime owned by AbortHandle + runtime
        drop(handle);
    }
    HijackServers { aborts }
}

/// Exact host, then parent suffixes (`a.b.corp` → `b.corp` → `corp`).
fn domain_servers_for<'a>(
    map: &'a HashMap<String, Vec<SocketAddr>>,
    host: &str,
) -> Option<&'a Vec<SocketAddr>> {
    if let Some(s) = map.get(host) {
        return Some(s);
    }
    let mut rest = host;
    while let Some((_, suffix)) = rest.split_once('.') {
        if let Some(s) = map.get(suffix) {
            return Some(s);
        }
        rest = suffix;
    }
    None
}

fn bind_hijack_pair(
    bind: SocketAddr,
    transparent: bool,
) -> Result<(UdpSocket, TcpListener, SocketAddr)> {
    let udp = bind_hijack_udp(bind, transparent)?;
    let local = udp.local_addr()?;
    let tcp = bind_hijack_tcp(local, transparent)?;
    Ok((udp, tcp, local))
}

fn configure_hijack_transparency(
    socket: &Socket,
    bind: SocketAddr,
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if transparent {
        if bind.is_ipv4() {
            socket.set_ip_transparent_v4(true).with_context(|| {
                format!("set IP_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        } else {
            socket.set_ip_transparent_v6(true).with_context(|| {
                format!("set IPV6_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, bind, transparent);
    Ok(())
}

async fn run_hijack_pair(
    udp: UdpSocket,
    tcp: TcpListener,
    resolver: Arc<DnsResolver>,
    transparent: bool,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_HIJACK_INFLIGHT));
    tokio::try_join!(
        run_hijack_udp(
            udp,
            Arc::clone(&resolver),
            Arc::clone(&permits),
            transparent,
        ),
        run_hijack_tcp(tcp, resolver, permits),
    )?;
    Ok(())
}

fn bind_hijack_udp(bind: SocketAddr, transparent: bool) -> Result<UdpSocket> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .with_context(|| format!("create reusable UDP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on UDP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on UDP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on UDP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    #[cfg(target_os = "linux")]
    {
        let (level, original_destination, packet_info, family) = if bind.is_ipv4() {
            (
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                libc::IP_PKTINFO,
                "IPv4",
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVORIGDSTADDR,
                libc::IPV6_RECVPKTINFO,
                "IPv6",
            )
        };
        set_bool_socket_option(socket.as_raw_fd(), level, original_destination, true)
            .with_context(|| format!("enable original destination on {family} hijack-dns"))?;
        set_bool_socket_option(socket.as_raw_fd(), level, packet_info, true)
            .with_context(|| format!("enable packet info on {family} hijack-dns"))?;
    }
    socket
        .set_nonblocking(true)
        .context("set hijack-dns UDP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable UDP hijack-dns {bind}"))?;
    let socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(socket).context("register reusable hijack-dns UDP socket with Tokio")
}

fn bind_hijack_tcp(bind: SocketAddr, transparent: bool) -> Result<TcpListener> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("create reusable TCP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on TCP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on TCP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on TCP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    socket
        .set_nonblocking(true)
        .context("set hijack-dns TCP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable TCP hijack-dns {bind}"))?;
    socket
        .listen(1024)
        .context("listen on reusable TCP hijack-dns socket")?;
    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener).context("register reusable hijack-dns TCP socket with Tokio")
}

async fn run_hijack_udp(
    sock: UdpSocket,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
    transparent: bool,
) -> Result<()> {
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; MAX_DNS_MESSAGE_SIZE];
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            received = recv_hijack_udp(&sock, &mut buf) => {
                let (req, peer, local_destination) = received?;
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS query at concurrency limit"));
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                let sock = Arc::clone(&sock);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        match answer_udp_query_for_client(
                            &resolver,
                            &req,
                            MAX_UDP_DNS_PAYLOAD,
                            peer,
                        )
                            .await
                        {
                            Ok(Some(resp)) => {
                                if let Err(error) = send_hijack_udp_response(
                                    &sock,
                                    local_destination,
                                    peer,
                                    &resp,
                                    transparent,
                                )
                                .await
                                {
                                    debug!(%error, "send hijack DNS UDP response failed");
                                }
                            }
                            Ok(None) => {}
                            Err(e) => debug!(error = %e, "hijack dns answer failed"),
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS UDP task failed");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct HijackUdpDestination {
    original: SocketAddr,
    local: SocketAddr,
}

#[cfg(not(target_os = "linux"))]
type HijackUdpDestination = ();

async fn recv_hijack_udp(
    socket: &UdpSocket,
    scratch: &mut [u8],
) -> Result<(Vec<u8>, SocketAddr, Option<HijackUdpDestination>)> {
    #[cfg(target_os = "linux")]
    {
        let datagram = recv_tproxy_udp(socket, scratch).await?;
        Ok((
            datagram.payload,
            datagram.source,
            Some(HijackUdpDestination {
                original: datagram.destination,
                local: datagram
                    .local_destination
                    .context("hijack DNS UDP datagram omitted local-destination metadata")?,
            }),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (length, peer) = socket.recv_from(scratch).await?;
        Ok((scratch[..length].to_vec(), peer, None))
    }
}

async fn send_hijack_udp_response(
    socket: &UdpSocket,
    destination: Option<HijackUdpDestination>,
    peer: SocketAddr,
    response: &[u8],
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let destination = destination.context("hijack DNS UDP response omitted its destination")?;
        if transparent {
            return send_tproxy_udp_reply(destination.original, peer, response).await;
        }
        return send_udp_reply_from(socket, destination.local, peer, response).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (destination, transparent);
        socket.send_to(response, peer).await?;
        Ok(())
    }
}

async fn run_hijack_tcp(
    listener: TcpListener,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS TCP connection at concurrency limit"));
                    drop(stream);
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        if let Err(error) =
                            serve_hijack_tcp_stream_for_client(stream, &resolver, peer).await
                        {
                            debug!(%error, "hijack DNS TCP connection failed");
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS TCP task failed");
                }
            }
        }
    }
}

fn try_hijack_permit(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(permits).try_acquire_owned().ok()
}

#[cfg(test)]
pub(crate) async fn serve_hijack_tcp_stream<S>(mut stream: S, resolver: &DnsResolver) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_hijack_tcp_stream_inner(&mut stream, resolver, None).await
}

pub(crate) async fn serve_hijack_tcp_stream_for_client<S>(
    mut stream: S,
    resolver: &DnsResolver,
    client: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    serve_hijack_tcp_stream_inner(&mut stream, resolver, Some((family, client))).await
}

async fn serve_hijack_tcp_stream_inner<S>(
    stream: &mut S,
    resolver: &DnsResolver,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(request) = read_dns_tcp_frame(stream).await? else {
            stream.shutdown().await?;
            return Ok(());
        };
        let Some(response) = answer_query_for_client(
            resolver,
            &request,
            client.map(|(family, _)| family),
            client.map(|(_, address)| address),
        )
        .await?
        else {
            continue;
        };
        let length =
            u16::try_from(response.len()).context("DNS TCP response exceeds 65535 bytes")?;
        tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await
        .context("DNS TCP response write timed out")??;
    }
}

async fn read_dns_tcp_frame<S>(stream: &mut S) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    let first = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read(&mut length[..1]))
        .await
        .context("DNS TCP connection idle timeout")??;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut length[1..]))
        .await
        .context("DNS TCP length prefix timed out")??;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        bail!("DNS TCP query has an empty frame");
    }
    let mut request = vec![0u8; length];
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut request))
        .await
        .context("DNS TCP query body timed out")??;
    Ok(Some(request))
}

#[cfg(test)]
pub(crate) async fn answer_udp_query(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
) -> Result<Option<Vec<u8>>> {
    answer_udp_query_inner(resolver, request, transport_limit, None).await
}

pub(crate) async fn answer_udp_query_for_client(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: SocketAddr,
) -> Result<Option<Vec<u8>>> {
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    answer_udp_query_inner(resolver, request, transport_limit, Some((family, client))).await
}

async fn answer_udp_query_inner(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<Option<Vec<u8>>> {
    let Some(response) = answer_query_for_client(
        resolver,
        request,
        client.map(|(family, _)| family),
        client.map(|(_, address)| address),
    )
    .await?
    else {
        return Ok(None);
    };
    let limit = dns_udp_payload_limit(request)?.min(transport_limit);
    if response.len() <= limit {
        return Ok(Some(response));
    }
    truncate_dns_response(&response).map(Some)
}

#[cfg(test)]
async fn answer_query(resolver: &DnsResolver, req: &[u8]) -> Result<Option<Vec<u8>>> {
    answer_query_for_family(resolver, req, None).await
}

#[cfg(test)]
async fn answer_query_for_family(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
) -> Result<Option<Vec<u8>>> {
    answer_query_for_client(resolver, req, client_family, None).await
}

async fn answer_query_for_client(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
    client: Option<SocketAddr>,
) -> Result<Option<Vec<u8>>> {
    if req.len() < 12 {
        bail!("short query");
    }
    let flags = u16::from_be_bytes([req[2], req[3]]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        bail!("unsupported DNS query flags");
    }
    if u16::from_be_bytes([req[4], req[5]]) != 1 {
        bail!("DNS query must contain exactly one question");
    }
    let id = &req[0..2];
    // parse qname + qtype from question
    let question = parse_dns_question(req)?;
    if question.qclass != 1 {
        bail!("unsupported DNS question class {}", question.qclass);
    }
    if let Some(policy_name) = resolver.pre_matching_policy(&question.name, client) {
        let policy = crate::runtime::reject::RejectPolicy::from_name(&policy_name)
            .expect("validated pre-matching policy must belong to the REJECT family");
        match resolver.cfg.reject_tracker.decide(policy, &question.name) {
            crate::runtime::reject::RejectDecision::Drop => return Ok(None),
            crate::runtime::reject::RejectDecision::Respond(
                crate::runtime::reject::RejectPolicy::NoDrop,
            ) if question.qtype == 1 => {
                return Ok(Some(address_response(req, &question, [198, 18, 0, 244])?));
            }
            crate::runtime::reject::RejectDecision::Respond(_) => {
                return Ok(Some(dns_error_response(req, &question, 0)?));
            }
        }
    }
    if normalize_name(&question.name) == "use-application-dns.net" {
        return Ok(Some(dns_error_response(req, &question, 3)?));
    }
    if question.qtype == 65 && !resolver.cfg.allow_svcb {
        return Ok(Some(dns_error_response(req, &question, 4)?));
    }
    if !matches!(question.qtype, 1 | 28) {
        return match resolver.relay_message(req, &question.name).await {
            Ok(response) => Ok(Some(response)),
            Err(error) => {
                debug!(
                    host = %question.name,
                    qtype = question.qtype,
                    %error,
                    "non-address DNS relay failed; returning SERVFAIL"
                );
                Ok(Some(dns_error_response(req, &question, 2)?))
            }
        };
    }
    let resolution = resolver
        .resolve_for_client_family(&question.name, question.qtype, client_family)
        .await;
    if resolution.upstream_failed && resolution.ips.is_empty() {
        return Ok(Some(dns_error_response(req, &question, 2)?));
    }
    if !resolution.fake
        && let Some(client) = client
    {
        resolver
            .remember_real_answers(client.ip(), &question.name, &resolution.ips)
            .await;
    }

    // Build response: copy question, add answers
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(id);
    // flags: response, recursion available
    let response_flags = 0x8000u16 | (flags & 0x0100) | 0x0080; // QR + client RD + RA
    out.extend_from_slice(&response_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    let answer_count = u16::try_from(resolution.ips.len()).context("too many DNS answers")?;
    out.extend_from_slice(&answer_count.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // question
    out.extend_from_slice(&req[12..question.end]);
    // answers
    let answer_ttl = if resolution.fake { 30_u32 } else { 60_u32 };
    for ip in resolution.ips {
        // name pointer to offset 12
        out.extend_from_slice(&[0xc0, 0x0c]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes()); // A
                out.extend_from_slice(&1u16.to_be_bytes()); // IN
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    if out.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS response exceeds 65535 bytes");
    }
    Ok(Some(out))
}

fn address_response(request: &[u8], question: &DnsQuestion, address: [u8; 4]) -> Result<Vec<u8>> {
    let mut response = dns_error_response(request, question, 0)?;
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x01, // A
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // 60s TTL
        0x00, 0x04,
    ]);
    response.extend_from_slice(&address);
    Ok(response)
}

fn dns_error_response(req: &[u8], question: &DnsQuestion, rcode: u16) -> Result<Vec<u8>> {
    if rcode > 0x0f {
        bail!("DNS response rcode is out of range");
    }
    let query_flags = u16::from_be_bytes([req[2], req[3]]);
    let response_flags = 0x8000u16 | (query_flags & 0x7900) | 0x0080 | rcode;
    let mut response = Vec::with_capacity(question.end);
    response.extend_from_slice(&req[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0; 6]);
    response.extend_from_slice(&req[12..question.end]);
    Ok(response)
}

fn dns_udp_payload_limit(message: &[u8]) -> Result<usize> {
    if message.len() < 12 {
        bail!("short query");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    for _ in 0..answer_count.saturating_add(authority_count) {
        offset = skip_dns_record(message, offset)?.0;
    }

    let mut limit = 512usize;
    for _ in 0..additional_count {
        let (next, record_type, class) = skip_dns_record(message, offset)?;
        if record_type == 41 {
            limit = usize::from(class).clamp(512, MAX_UDP_DNS_PAYLOAD);
        }
        offset = next;
    }
    Ok(limit)
}

fn skip_dns_record(message: &[u8], offset: usize) -> Result<(usize, u16, u16)> {
    let header = skip_name(message, offset)?;
    if header + 10 > message.len() {
        bail!("truncated DNS resource record");
    }
    let record_type = u16::from_be_bytes([message[header], message[header + 1]]);
    let class = u16::from_be_bytes([message[header + 2], message[header + 3]]);
    let data_length = usize::from(u16::from_be_bytes([
        message[header + 8],
        message[header + 9],
    ]));
    let next = header
        .checked_add(10)
        .and_then(|offset| offset.checked_add(data_length))
        .context("DNS resource record length overflow")?;
    if next > message.len() {
        bail!("truncated DNS resource record data");
    }
    Ok((next, record_type, class))
}

fn truncate_dns_response(response: &[u8]) -> Result<Vec<u8>> {
    let question = parse_dns_question(response)?;
    let mut truncated = response[..question.end].to_vec();
    let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
    truncated[2..4].copy_from_slice(&flags.to_be_bytes());
    truncated[6..12].fill(0);
    Ok(truncated)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
    end: usize,
}

fn parse_dns_question(msg: &[u8]) -> Result<DnsQuestion> {
    if msg.len() < 12 {
        bail!("DNS message is too short");
    }
    let (name, end_of_name) = parse_dns_name(msg, 12)?;
    if end_of_name + 4 > msg.len() {
        bail!("DNS question is truncated");
    }
    Ok(DnsQuestion {
        name,
        qtype: u16::from_be_bytes([msg[end_of_name], msg[end_of_name + 1]]),
        qclass: u16::from_be_bytes([msg[end_of_name + 2], msg[end_of_name + 3]]),
        end: end_of_name + 4,
    })
}

fn parse_dns_name(msg: &[u8], start: usize) -> Result<(String, usize)> {
    let mut offset = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut expanded_len = 0usize;
    let mut visited = std::collections::HashSet::new();

    loop {
        if offset >= msg.len() {
            bail!("DNS name exceeds message");
        }
        let length = msg[offset];
        if length == 0 {
            let end = next.unwrap_or(offset + 1);
            return Ok((labels.join(".").to_ascii_lowercase(), end));
        }
        if length & 0xc0 == 0xc0 {
            if offset + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((length & 0x3f) as usize) << 8) | msg[offset + 1] as usize;
            if !visited.insert(pointer) {
                bail!("cyclic DNS name pointer");
            }
            next.get_or_insert(offset + 2);
            offset = pointer;
            jumps += 1;
            if jumps > 64 {
                bail!("too many DNS name pointers");
            }
            continue;
        }
        if length & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let length = length as usize;
        offset += 1;
        if offset + length > msg.len() {
            bail!("DNS label exceeds message");
        }
        expanded_len = expanded_len.saturating_add(length + 1);
        if expanded_len > 255 {
            bail!("DNS name is too long");
        }
        let label =
            std::str::from_utf8(&msg[offset..offset + length]).context("DNS label is not UTF-8")?;
        labels.push(label.to_string());
        offset += length;
    }
}

// --- shared wire helpers ---

fn normalize_name(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_absolute_simple_name(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_name(trimmed);
    trimmed.ends_with('.')
        && !normalized.is_empty()
        && !normalized.contains('.')
        && normalized.parse::<IpAddr>().is_err()
}

fn uses_system_hostname_resolver(host: &str) -> bool {
    let normalized = normalize_name(host);
    if normalized.is_empty() || normalized.parse::<IpAddr>().is_ok() {
        return false;
    }
    normalized.ends_with(".local") || (!normalized.contains('.') && !is_absolute_simple_name(host))
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn validate_query_name(name: &str) -> Result<String> {
    let name = normalize_name(name);
    if name.is_empty() {
        bail!("DNS query name must not be empty");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(name);
    }
    if name.len() > 253 {
        bail!("DNS query name is too long");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS query name contains an invalid label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("DNS query name contains an invalid label");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("DNS query name contains unsupported characters");
        }
    }
    Ok(name)
}

fn record_dns_step(
    steps: &mut Vec<ControlDnsStep>,
    enabled: bool,
    stage: &str,
    status: &str,
    started: Instant,
) {
    if !enabled {
        return;
    }
    steps.push(ControlDnsStep {
        stage: stage.into(),
        status: status.into(),
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
}

async fn lookup_etc_hosts(host: &str) -> Vec<IpAddr> {
    crate::runtime::etc_hosts::lookup(host).await
}

async fn query_udp(server: SocketAddr, name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let q = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange(server, &q, 1).await;
    }
    let q6 = build_query(name, 28)?;
    // Two serial RTTs per lookup add up; query both families concurrently.
    query_address_families(udp_exchange(server, &q, 1), udp_exchange(server, &q6, 28)).await
}

/// Resolve one policy endpoint using the configured system DNS servers while
/// binding every query socket to the policy's selected interface.
///
/// This intentionally bypasses the shared resolver cache: answers obtained on
/// one interface must not be reused by a policy bound to another interface.
pub(crate) async fn resolve_system_on_interface(
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<Vec<IpAddr>> {
    let servers = system_dns_servers()?;
    let (answer, _) = race_first_nonempty(
        servers
            .into_iter()
            .map(|server| query_udp_on_interface(server, name, want_v6, binding)),
    )
    .await;
    answer.map(|answer| answer.ips).with_context(|| {
        format!(
            "DNS lookup for {name} on interface `{}` failed",
            binding.name()
        )
    })
}

async fn query_udp_on_interface(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<AddressAnswer> {
    let query_v4 = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange_on_interface(server, &query_v4, 1, binding).await;
    }
    let query_v6 = build_query(name, 28)?;
    query_address_families(
        udp_exchange_on_interface(server, &query_v4, 1, binding),
        udp_exchange_on_interface(server, &query_v6, 28, binding),
    )
    .await
}

async fn udp_exchange_on_interface(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    binding: crate::runtime::outbound::InterfaceBinding,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let options = DialOptions::default().with_interface(Some(binding));
        let socket = crate::runtime::outbound::bind_udp_socket(server.is_ipv6(), options)?;
        socket.connect(server).await?;
        socket.send(query).await?;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = socket.recv(&mut response).await?;
        response.truncate(length);
        if validate_dns_response_message(query, &response, true)? {
            let mut stream = tcp_connect_with_addresses(
                &server.ip().to_string(),
                server.port(),
                options,
                ResolvedAddresses::resolved([server.ip()]),
            )
            .await?;
            stream.write_u16(query.len() as u16).await?;
            stream.write_all(query).await?;
            stream.flush().await?;
            let length = stream.read_u16().await? as usize;
            let mut response = vec![0_u8; length];
            stream.read_exact(&mut response).await?;
            validate_dns_response(query, &response)?;
            return parse_answers(&response, qtype);
        }
        parse_answers(&response, qtype)
    })
    .await
    .with_context(|| {
        format!(
            "DNS query to {server} on interface `{}` timed out",
            binding.name()
        )
    })?
}

async fn query_system_addresses(name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let addresses = tokio::time::timeout(QUERY_TIMEOUT, tokio::net::lookup_host((name, 0)))
        .await
        .with_context(|| format!("system DNS lookup for {name} timed out"))?
        .with_context(|| format!("system DNS lookup for {name}"))?;
    let mut ips = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if (want_v6 || ip.is_ipv4()) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(AddressAnswer { ips, ttl: None })
}

async fn system_resolver_message(query: &[u8]) -> Result<Vec<u8>> {
    let query = query.to_vec();
    tokio::time::timeout(
        QUERY_TIMEOUT,
        tokio::task::spawn_blocking(move || system_resolver_message_blocking(&query)),
    )
    .await
    .context("system resolver query timed out")?
    .context("system resolver task failed")?
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    use std::ffi::{CString, c_int};

    let question = parse_dns_question(query)?;
    let name = CString::new(question.name).context("DNS name contains a NUL byte")?;
    let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
    // SAFETY: pointers remain valid for the duration of the synchronous call,
    // and the output buffer length is passed exactly as allocated.
    let length = unsafe {
        platform_res_query(
            name.as_ptr(),
            i32::from(question.qclass),
            i32::from(question.qtype),
            response.as_mut_ptr(),
            c_int::try_from(response.len()).expect("DNS message limit fits c_int"),
        )
    };
    if length < 0 {
        bail!("system resolver query failed");
    }
    response.truncate(usize::try_from(length).context("invalid system DNS response length")?);
    if response.len() < 2 {
        bail!("system DNS response is too short");
    }
    response[0..2].copy_from_slice(&query[0..2]);
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_9_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_resolver_message_blocking(_query: &[u8]) -> Result<Vec<u8>> {
    bail!("system resolver wire queries are unsupported on this platform")
}

fn udp_bind_address(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[cfg(test)]
mod udp_bind_address_tests {
    use super::udp_bind_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn selects_unspecified_address_for_server_family() {
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }
}

async fn udp_exchange(server: SocketAddr, query: &[u8], qtype: u16) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let sock = UdpSocket::bind(udp_bind_address(server)).await?;
        sock.connect(server).await?;
        sock.send(query).await?;
        let mut buf = [0_u8; 1500];
        let length = sock.recv(&mut buf).await?;
        let response = &buf[..length];
        if validate_dns_response_message(query, response, true)? {
            return tcp_exchange(server, query, qtype).await;
        }
        parse_answers(response, qtype)
    })
    .await
    .context("dns query timeout")?
}

async fn udp_exchange_message(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let socket = UdpSocket::bind(udp_bind_address(server)).await?;
        socket.connect(server).await?;
        socket.send(query).await?;
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = socket.recv(&mut response).await?;
        response.truncate(length);
        if validate_dns_response_for_relay(query, &response, true)? {
            return tcp_exchange_message(server, query).await;
        }
        Ok(response)
    })
    .await
    .with_context(|| format!("DNS query to {server} timed out"))?
}

fn append_dns_response_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let next_len = body
        .len()
        .checked_add(chunk.len())
        .context("dns-over-https response length overflow")?;
    if next_len > MAX_DNS_MESSAGE_SIZE {
        bail!("dns-over-https response exceeds wire message limit");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod doh_body_limit_tests {
    use super::{MAX_DNS_MESSAGE_SIZE, append_dns_response_chunk};

    #[test]
    fn accepts_wire_limit_and_rejects_oversized_chunked_body() {
        let mut body = vec![0_u8; MAX_DNS_MESSAGE_SIZE - 1];
        append_dns_response_chunk(&mut body, &[1]).expect("wire-size response must be accepted");
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);

        let error = append_dns_response_chunk(&mut body, &[2])
            .expect_err("oversized response must be rejected");
        assert!(error.to_string().contains("exceeds wire message limit"));
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);
    }
}

async fn tcp_exchange(server: SocketAddr, query: &[u8], qtype: u16) -> Result<AddressAnswer> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS query exceeds the TCP framing limit");
    }
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    stream.write_u16(query.len() as u16).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let length = stream.read_u16().await? as usize;
    if length < 12 {
        bail!("DNS TCP response is too short");
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    validate_dns_response(query, &response)?;
    parse_answers(&response, qtype)
}

async fn tcp_exchange_message(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    let response = dns_tcp_exchange(&mut stream, query).await?;
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

/// Races futures and returns the first non-empty success, dropping the rest.
/// The second value reports whether every candidate failed.
async fn race_first_nonempty<F>(
    futures: impl IntoIterator<Item = F>,
) -> (Option<AddressAnswer>, bool)
where
    F: std::future::Future<Output = Result<AddressAnswer>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut failed = false;
    let mut responded = false;
    while let Some(result) = running.next().await {
        match result {
            Ok(found) if !found.ips.is_empty() => return (Some(found), failed),
            Ok(_) => responded = true,
            Err(_) => failed = true,
        }
    }
    (None, failed && !responded)
}

/// Returns the first structurally valid wire response. An upstream rcode is a
/// result, not a transport failure, so NXDOMAIN/SERVFAIL stop the race just as
/// NOERROR does.
async fn race_first_response<F>(futures: impl IntoIterator<Item = F>) -> Result<Vec<u8>>
where
    F: std::future::Future<Output = Result<Vec<u8>>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut last_error = None;
    while let Some(result) = running.next().await {
        match result {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS upstream list is empty")))
}

fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for raw DNS relay")?;
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if !fields
            .next()
            .is_some_and(|field| field.eq_ignore_ascii_case("nameserver"))
        {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let address = raw_address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split('%')
            .next()
            .unwrap_or(raw_address);
        let Ok(address) = address.parse::<IpAddr>() else {
            continue;
        };
        let server = SocketAddr::new(address, 53);
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver");
    }
    Ok(servers)
}

pub(crate) fn build_probe_query(name: &str) -> Result<Vec<u8>> {
    build_query(name, 1)
}

pub(crate) fn validate_probe_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response(query, response)
}

fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>> {
    let id = rand::random::<u16>();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            bail!("dns label too long");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn validate_dns_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response_message(query, response, false).map(|_| ())
}

fn validate_dns_response_for_relay(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

/// Validates the response identity and returns whether the TC bit is set.
/// Callers may allow TC only when they immediately retry the same query over
/// a reliable transport.
fn validate_dns_response_message(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    let rcode = response_flags & 0x000f;
    if rcode != 0 {
        bail!("DNS response error code {rcode}");
    }
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

fn validate_dns_response_envelope(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    if query.len() < 12 || response.len() < 12 {
        bail!("DNS query or response is too short");
    }
    if query[0..2] != response[0..2] {
        bail!("DNS response transaction ID mismatch");
    }

    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if query_flags & 0x8000 != 0 {
        bail!("DNS query has the response bit set");
    }
    if response_flags & 0x8000 == 0 {
        bail!("DNS response is missing the response bit");
    }
    if query_flags & 0x7800 != response_flags & 0x7800 {
        bail!("DNS response opcode mismatch");
    }
    let truncated = response_flags & 0x0200 != 0;
    if truncated && !allow_truncated {
        bail!("truncated DNS response is not supported");
    }

    let query_questions = u16::from_be_bytes([query[4], query[5]]);
    let response_questions = u16::from_be_bytes([response[4], response[5]]);
    if query_questions != 1 || response_questions != 1 {
        bail!("DNS message must contain exactly one question");
    }
    let query_question = parse_dns_question(query)?;
    let response_question = parse_dns_question(response)?;
    if query_question.name != response_question.name
        || query_question.qtype != response_question.qtype
        || query_question.qclass != response_question.qclass
    {
        bail!("DNS response question mismatch");
    }
    Ok(truncated)
}

fn validate_dns_message_structure(message: &[u8]) -> Result<()> {
    if message.len() < 12 {
        bail!("DNS message is too short");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    let record_count = answer_count
        .checked_add(authority_count)
        .and_then(|count| count.checked_add(additional_count))
        .context("DNS resource record count overflow")?;
    for _ in 0..record_count {
        offset = skip_dns_record(message, offset)?.0;
    }
    if offset != message.len() {
        bail!("DNS message contains trailing bytes");
    }
    Ok(())
}

fn parse_answers(msg: &[u8], want_type: u16) -> Result<AddressAnswer> {
    if msg.len() < 12 {
        bail!("dns short");
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_name(msg, off)?;
        if off + 4 > msg.len() {
            bail!("truncated DNS question");
        }
        off += 4;
    }
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            bail!("truncated DNS answer header");
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            bail!("truncated DNS answer data");
        }
        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
        if rtype == want_type {
            if want_type == 1 && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    msg[off],
                    msg[off + 1],
                    msg[off + 2],
                    msg[off + 3],
                )));
            } else if want_type == 28 && rdlen == 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&msg[off..off + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
        }
        off += rdlen;
    }
    Ok(AddressAnswer {
        ips,
        ttl: min_ttl.map(|seconds| Duration::from_secs(u64::from(seconds))),
    })
}

async fn query_address_families<V4, V6>(v4: V4, v6: V6) -> Result<AddressAnswer>
where
    V4: std::future::Future<Output = Result<AddressAnswer>>,
    V6: std::future::Future<Output = Result<AddressAnswer>>,
{
    tokio::pin!(v4);
    tokio::pin!(v6);
    tokio::select! {
        v4_result = &mut v4 => {
            if v4_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v6).await {
                    Ok(v6_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "AAAA", "DNS family response grace elapsed; returning partial answer");
                        v4_result
                    }
                };
            }
            merge_address_results(v4_result, v6.await)
        }
        v6_result = &mut v6 => {
            if v6_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v4).await {
                    Ok(v4_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "A", "DNS family response grace elapsed; returning partial answer");
                        v6_result
                    }
                };
            }
            merge_address_results(v4.await, v6_result)
        }
    }
}

fn merge_address_results(
    v4: Result<AddressAnswer>,
    v6: Result<AddressAnswer>,
) -> Result<AddressAnswer> {
    match (v4, v6) {
        (Ok(v4), Ok(v6)) => Ok(merge_address_answers(v4, v6)),
        (Ok(v4), Err(_)) if !v4.ips.is_empty() => Ok(v4),
        (Err(_), Ok(v6)) if !v6.ips.is_empty() => Ok(v6),
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => Err(error),
        (Err(v4_error), Err(v6_error)) => {
            Err(v6_error.context(format!("A query also failed: {v4_error:#}")))
        }
    }
}

fn merge_address_answers(mut first: AddressAnswer, second: AddressAnswer) -> AddressAnswer {
    first.ips.extend(second.ips);
    first.ttl = match (first.ttl, second.ttl) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
        (None, None) => None,
    };
    first
}

fn skip_name(msg: &[u8], mut off: usize) -> Result<usize> {
    loop {
        if off >= msg.len() {
            bail!("dns name overflow");
        }
        let len = msg[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((len & 0x3f) as usize) << 8) | usize::from(msg[off + 1]);
            if pointer >= msg.len() {
                bail!("DNS name pointer exceeds message");
            }
            return Ok(off + 2);
        }
        if len & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let next = off + 1 + len as usize;
        if next > msg.len() {
            bail!("DNS name exceeds message");
        }
        off = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::geoip::GeoDb;
    use crate::runtime::group::PolicyEngine;
    use crate::runtime::policy::PolicyTable;
    use crate::runtime::router::Router;
    use std::path::PathBuf;

    fn empty_response(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..12].fill(0);
        response
    }

    fn a_response(query: &[u8], address: Ipv4Addr) -> Vec<u8> {
        a_response_with_ttl(query, address, 60)
    }

    fn a_response_with_ttl(query: &[u8], address: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut response = empty_response(query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x01, // A
            0x00, 0x01, // IN
        ]);
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&[0x00, 0x04]);
        response.extend_from_slice(&address.octets());
        response
    }

    fn append_a_answer(response: &mut Vec<u8>, address: Ipv4Addr, ttl: u32) {
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x01, // A
            0x00, 0x01, // IN
        ]);
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&[0x00, 0x04]);
        response.extend_from_slice(&address.octets());
    }

    fn aaaa_response(query: &[u8], address: Ipv6Addr) -> Vec<u8> {
        let mut response = empty_response(query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x1c, // AAAA
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x10,
        ]);
        response.extend_from_slice(&address.octets());
        response
    }

    fn txt_response(query: &[u8], text: &[u8]) -> Vec<u8> {
        assert!(text.len() <= u8::MAX as usize);
        let mut response = empty_response(query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
        ]);
        let data_length = u16::try_from(text.len() + 1).unwrap();
        response.extend_from_slice(&data_length.to_be_bytes());
        response.push(text.len() as u8);
        response.extend_from_slice(text);
        response
    }

    fn dot_test_acceptor() -> tokio_rustls::TlsAcceptor {
        let certified = rcgen::generate_simple_self_signed(vec!["dot.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    fn encrypted_quic_test_endpoint(server_name: &str, alpn: &[u8]) -> quinn::Endpoint {
        use quinn::crypto::rustls::QuicServerConfig;

        let certified = rcgen::generate_simple_self_signed(vec![server_name.into()]).unwrap();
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
        tls.alpn_protocols = vec![alpn.to_vec()];
        let server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    async fn serve_doh3_queries(
        endpoint: quinn::Endpoint,
        count: usize,
    ) -> (
        Vec<String>,
        quinn::Endpoint,
        quinn::Connection,
        h3::server::Connection<h3_quinn::Connection, Bytes>,
    ) {
        let incoming = endpoint
            .accept()
            .await
            .expect("DoH3 client did not connect");
        let connection = incoming.await.expect("DoH3 handshake failed");
        let connection_guard = connection.clone();
        let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            let resolver = h3.accept().await.unwrap().expect("missing DoH3 request");
            let (request, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().scheme_str(), Some("https"));
            assert_eq!(request.uri().path(), "/dns-query");
            assert_eq!(
                request.headers()[hyper::header::CONTENT_TYPE],
                "application/dns-message"
            );
            let mut query = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    query.extend_from_slice(bytes);
                    let length = bytes.len();
                    chunk.advance(length);
                }
            }
            names.push(parse_dns_question(&query).unwrap().name);
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 55));
            stream
                .send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(Bytes::from(response)).await.unwrap();
            stream.finish().await.unwrap();
        }
        (names, endpoint, connection_guard, h3)
    }

    async fn serve_doq_queries(endpoint: quinn::Endpoint, count: usize) -> Vec<String> {
        let incoming = endpoint.accept().await.expect("DoQ client did not connect");
        let connection = incoming.await.expect("DoQ handshake failed");
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let length = receive.read_u16().await.unwrap() as usize;
            let mut query = vec![0; length];
            receive.read_exact(&mut query).await.unwrap();
            assert!(receive.read_to_end(1).await.unwrap().is_empty());
            assert_eq!(&query[0..2], &[0, 0], "DoQ query ID must be zero");
            names.push(parse_dns_question(&query).unwrap().name);

            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
            send.write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            send.stopped().await.unwrap();
        }
        names
    }

    async fn read_dot_query<S>(stream: &mut S) -> Vec<u8>
    where
        S: AsyncRead + Unpin,
    {
        let length = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        stream.read_exact(&mut query).await.unwrap();
        query
    }

    async fn write_dot_response<S>(stream: &mut S, query: &[u8])
    where
        S: AsyncWrite + Unpin,
    {
        let response = a_response(query, Ipv4Addr::new(203, 0, 113, 53));
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn outbound_resolver(
        config: DnsConfig,
        rules: &str,
        selection: Option<(&str, &str)>,
    ) -> Arc<DnsResolver> {
        let profile = parse_str(
            rules,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        if let Some((group, member)) = selection {
            engine.select_member(group, member).await.unwrap();
        }
        DnsResolver::new_with_outbound(config, router, engine, GeoDb::empty())
    }

    async fn serve_bootstrap_query(socket: UdpSocket, expected: &str) -> String {
        let mut request = [0u8; 512];
        let (length, peer) = socket.recv_from(&mut request).await.unwrap();
        let question = parse_dns_question(&request[..length]).unwrap();
        assert_eq!(question.name, expected);
        let response = a_response(&request[..length], Ipv4Addr::LOCALHOST);
        socket.send_to(&response, peer).await.unwrap();
        question.name
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        let (header_end, content_length) = loop {
            let mut chunk = [0u8; 1024];
            let length = stream.read(&mut chunk).await.unwrap();
            assert!(length > 0, "HTTP request closed before headers");
            request.extend_from_slice(&chunk[..length]);
            assert!(
                request.len() <= 16 * 1024,
                "HTTP request headers are too large"
            );
            if let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                let header_end = header_end + 4;
                let headers = std::str::from_utf8(&request[..header_end]).unwrap();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                break (header_end, content_length);
            }
        };
        while request.len() < header_end + content_length {
            let mut chunk = [0u8; 1024];
            let length = stream.read(&mut chunk).await.unwrap();
            assert!(length > 0, "HTTP request closed before body");
            request.extend_from_slice(&chunk[..length]);
        }
        request[header_end..header_end + content_length].to_vec()
    }

    #[test]
    fn host_section_parsed() {
        let p = parse_str(
            "[Host]\nexample.com = 1.2.3.4\nfoo.bar = 10.0.0.1, 10.0.0.2\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = DnsConfig::from_profile(&p, true, false, None);
        assert_eq!(
            cfg.static_hosts.get("example.com").unwrap()[0],
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn host_server_directive() {
        let p = parse_str(
            "[Host]\ncorp.internal = server:10.0.0.53\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = DnsConfig::from_profile(&p, true, false, None);
        assert!(cfg.domain_servers.contains_key("corp.internal"));
        assert_eq!(
            cfg.domain_servers["corp.internal"][0].ip(),
            "10.0.0.53".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn advanced_host_resolvers_are_parsed_atomically() {
        let profile = parse_str(
            "[Host]\n\
             plain.test = server:192.0.2.53, [2001:db8::53]:5353\n\
             encrypted.test = server:tcp://dns.example.test:5353, https://dns.example.test/dns-query, h3://dns.example.test/dns-query, tls://[2001:db8::53]:8853, quic://dns.example.test:8853\n\
             system.test = server:system, syslib, force-syslib\n\
             invalid.test = server:https://dns.example.test/dns-query#fragment\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let config = DnsConfig::from_profile(&profile, false, true, None);

        assert!(matches!(
            config.host_mappings[0].action,
            HostMappingAction::Resolvers(ref endpoints)
                if endpoints == &[
                    HostResolverEndpoint::Plain("192.0.2.53:53".parse().unwrap()),
                    HostResolverEndpoint::Plain("[2001:db8::53]:5353".parse().unwrap()),
                ]
        ));
        assert!(matches!(
            config.host_mappings[1].action,
            HostMappingAction::Resolvers(ref endpoints)
                if endpoints.len() == 5
                    && matches!(endpoints[0], HostResolverEndpoint::Encrypted(EncryptedUpstream::Tcp { ref host, port: 5353 }) if host == "dns.example.test")
                    && matches!(endpoints[1], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doh { .. }))
                    && matches!(endpoints[2], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doh3 { .. }))
                    && matches!(endpoints[3], HostResolverEndpoint::Encrypted(EncryptedUpstream::Dot { addr, ref sni }) if addr == "[2001:db8::53]:8853".parse().unwrap() && sni == "2001:db8::53")
                    && matches!(endpoints[4], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doq { .. }))
        ));
        assert!(matches!(
            config.host_mappings[2].action,
            HostMappingAction::Resolvers(ref endpoints)
                if endpoints == &[
                    HostResolverEndpoint::System,
                    HostResolverEndpoint::System,
                    HostResolverEndpoint::ForceSystem,
                ]
        ));
        assert!(matches!(
            config.host_mappings[3].action,
            HostMappingAction::Invalid
        ));
    }

    #[test]
    fn host_sets_expand_domain_rules_in_declaration_order() {
        let profile = parse_str(
            "[Ruleset Local]\n\
             DOMAIN,exact.set.test\n\
             DOMAIN-SUFFIX,suffix.set.test\n\
             DOMAIN-KEYWORD,needle\n\
             IP-CIDR,192.0.2.0/24\n\
             [Host]\n\
             first.test = 192.0.2.1\n\
             RULE-SET:Local = server:192.0.2.53\n\
             *.suffix.set.test = 192.0.2.2\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let base = std::env::temp_dir();
        let mappings = expand_host_set_mappings(&profile, base, &HashMap::new()).unwrap();

        assert_eq!(
            mappings
                .iter()
                .map(|mapping| mapping.pattern.as_str())
                .collect::<Vec<_>>(),
            [
                "first.test",
                "exact.set.test",
                "suffix.set.test",
                "*.suffix.set.test",
                "*needle*",
                "*.suffix.set.test",
            ]
        );
        let resolver = DnsResolver::new(
            DnsConfig::from_profile(&profile, false, false, None)
                .with_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new())
                .unwrap(),
        );
        assert!(matches!(
            resolver.host_lookup("suffix.set.test"),
            HostLookup::Resolvers { .. }
        ));
        assert!(matches!(
            resolver.host_lookup("child.suffix.set.test"),
            HostLookup::Resolvers { .. }
        ));
        assert!(matches!(
            resolver.host_lookup("child.exact.set.test"),
            HostLookup::None { .. }
        ));
    }

    #[test]
    fn host_set_expansion_uses_remote_text_and_ignores_ip_rules() {
        let profile = parse_str(
            "[Host]\n\
             RULE-SET:https://sets.example.test/hosts.list = 192.0.2.20\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut remote = HashMap::new();
        remote.insert(
            "https://sets.example.test/hosts.list".to_string(),
            "DOMAIN,remote.set.test\nIP-CIDR,192.0.2.0/24\n".to_string(),
        );

        let mappings = expand_host_set_mappings(&profile, std::env::temp_dir(), &remote).unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].pattern, "remote.set.test");
        assert!(matches!(
            mappings[0].action,
            HostMappingAction::Addresses(ref addresses)
                if addresses == &["192.0.2.20".parse::<IpAddr>().unwrap()]
        ));
    }

    #[test]
    fn invalid_host_set_candidate_fails_closed() {
        let profile = parse_str(
            "[Host]\n\
             DOMAIN-SET:https://sets.example.test/missing.list = 192.0.2.30\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error =
            expand_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new()).unwrap_err();
        assert!(error.to_string().contains("remote source is unavailable"));
        assert!(!error.to_string().contains("https://"));
    }

    #[test]
    fn resolver_suffix_matching_prefers_the_longest_item() {
        let profile = parse_str(
            "[Host]\n\
             example.test = server:192.0.2.1\n\
             child.example.test = server:192.0.2.2\n\
             *.wild.test = server:192.0.2.3\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let config = DnsConfig::from_profile(&profile, false, false, None);
        let endpoint = |host| match matching_host_mapping(&config.host_mappings, host) {
            Some(mapping) => match &mapping.action {
                HostMappingAction::Resolvers(endpoints) => endpoints[0].clone(),
                _ => panic!("missing resolver mapping for {host}"),
            },
            None => panic!("missing resolver mapping for {host}"),
        };

        assert_eq!(
            endpoint("deep.child.example.test"),
            HostResolverEndpoint::Plain("192.0.2.2:53".parse().unwrap())
        );
        assert_eq!(
            endpoint("other.example.test"),
            HostResolverEndpoint::Plain("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            endpoint("one.wild.test"),
            HostResolverEndpoint::Plain("192.0.2.3:53".parse().unwrap())
        );
    }

    #[test]
    fn proxy_target_uses_only_direct_ip_mappings() {
        let profile = parse_str(
            "[Host]\n\
             multi.example.test = 192.0.2.10, 192.0.2.11, 2001:db8::10\n\
             alias.example.test = multi.example.test\n\
             resolver.example.test = server:192.0.2.53\n\
             *.wild.example.test = 192.0.2.20\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

        let selected = resolver.local_proxy_target("multi.example.test").unwrap();
        assert!(
            ["192.0.2.10", "192.0.2.11"]
                .into_iter()
                .any(|address| address.parse::<IpAddr>().unwrap() == selected)
        );
        assert_eq!(
            resolver.local_proxy_target("one.wild.example.test"),
            Some("192.0.2.20".parse().unwrap())
        );
        assert_eq!(resolver.local_proxy_target("alias.example.test"), None);
        assert_eq!(resolver.local_proxy_target("resolver.example.test"), None);
        assert_eq!(resolver.local_proxy_target("192.0.2.99"), None);
    }

    #[test]
    fn proxy_target_random_choice_respects_ip_family() {
        let addresses = [
            "192.0.2.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        ];
        assert_eq!(
            choose_local_proxy_address(&addresses, false, |len| len - 1),
            Some("192.0.2.2".parse().unwrap())
        );
        assert_eq!(
            choose_local_proxy_address(&addresses, true, |_| 1),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn explicit_wildcard_keeps_declaration_order_over_suffix_fallback() {
        let profile = parse_str(
            "[Host]\n\
             *.example.test = server:192.0.2.10\n\
             child.example.test = server:192.0.2.11\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let config = DnsConfig::from_profile(&profile, false, false, None);
        let mapping = matching_host_mapping(&config.host_mappings, "child.example.test").unwrap();
        assert_eq!(mapping.pattern, "*.example.test");
    }

    #[tokio::test]
    async fn multiple_host_resolvers_race_for_the_first_address_answer() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_address = silent.local_addr().unwrap();
        let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working_address = working.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = working.recv_from(&mut query).await.unwrap();
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 23));
            working.send_to(&response, peer).await.unwrap();
        });
        let profile = parse_str(
            &format!("[Host]\nrace.test = server:{silent_address}, {working_address}\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

        assert_eq!(
            resolver.resolve("race.test").await,
            vec!["203.0.113.23".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn host_doh_resolver_reuses_the_encrypted_exchange_path() {
        let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_address = doh.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = doh.accept().await.unwrap();
            let query = read_http_request(&mut stream).await;
            assert_eq!(parse_dns_question(&query).unwrap().name, "mapped.test");
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 24));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(&response).await.unwrap();
        });
        let profile = parse_str(
            &format!("[Host]\nmapped.test = server:http://{doh_address}/dns-query\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

        assert_eq!(
            resolver.resolve("mapped.test").await,
            vec!["203.0.113.24".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn host_mappings_preserve_order_wildcards_addresses_and_aliases() {
        let profile = parse_str(
            "[Host]\n\
             *.example = 203.0.113.1\n\
             exact.example = 203.0.113.2\n\
             single?.test = 203.0.113.3, 2001:db8::3\n\
             alias.test = target.test\n\
             target.test = 203.0.113.4, 2001:db8::4\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = DnsConfig::from_profile(&profile, false, true, None);
        config.use_system_resolvers = false;
        let resolver = DnsResolver::new(config);

        assert_eq!(
            resolver.resolve("exact.example").await,
            vec!["203.0.113.1".parse::<IpAddr>().unwrap()],
            "the first wildcard wins over a later exact item"
        );
        assert_eq!(
            resolver.resolve("single1.test").await,
            vec![
                "203.0.113.3".parse::<IpAddr>().unwrap(),
                "2001:db8::3".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(
            resolver.resolve("alias.test").await,
            vec![
                "203.0.113.4".parse::<IpAddr>().unwrap(),
                "2001:db8::4".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(resolver.resolve("single12.test").await.is_empty());
        assert!(resolver.resolve("unmatched.invalid").await.is_empty());
    }

    #[tokio::test]
    async fn host_alias_cycle_depth_and_invalid_targets_fail_closed() {
        let mut profile = String::from(
            "[Host]\ncycle-a.test = cycle-b.test\ncycle-b.test = cycle-a.test\ninvalid.test = bad alias\n",
        );
        for depth in 0..MAX_HOST_ALIAS_DEPTH {
            profile.push_str(&format!(
                "allowed-{depth}.test = allowed-{}.test\n",
                depth + 1
            ));
        }
        profile.push_str(&format!(
            "allowed-{MAX_HOST_ALIAS_DEPTH}.test = 203.0.113.16\n"
        ));
        for depth in 0..=MAX_HOST_ALIAS_DEPTH {
            profile.push_str(&format!(
                "too-deep-{depth}.test = too-deep-{}.test\n",
                depth + 1
            ));
        }
        profile.push_str(&format!(
            "too-deep-{}.test = 203.0.113.17\n",
            MAX_HOST_ALIAS_DEPTH + 1
        ));
        let profile = parse_str(
            &profile,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

        assert!(resolver.resolve("cycle-a.test").await.is_empty());
        assert!(resolver.resolve("invalid.test").await.is_empty());
        assert_eq!(
            resolver.resolve("allowed-0.test").await,
            vec!["203.0.113.16".parse::<IpAddr>().unwrap()]
        );
        assert!(resolver.resolve("too-deep-0.test").await.is_empty());
    }

    #[tokio::test]
    async fn proxy_server_resolution_bypasses_host_mappings() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
            let question = parse_dns_question(&query[..length]).unwrap();
            assert_eq!(question.name, "proxy.example.test");
            let response = a_response(&query[..length], Ipv4Addr::new(192, 0, 2, 53));
            upstream.send_to(&response, peer).await.unwrap();
        });
        let profile = parse_str(
            "[Host]\nproxy.example.test = 203.0.113.53\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = DnsConfig::from_profile(&profile, false, false, None);
        config.servers = vec![upstream_address];
        let resolver = DnsResolver::new(config);

        assert_eq!(
            resolver.resolve("proxy.example.test").await,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolver.resolve_proxy_server("proxy.example.test").await,
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[test]
    fn host_wildcards_match_the_whole_hostname() {
        assert!(DomainWildcardPattern::new("*google.com").is_match("google.com"));
        assert!(DomainWildcardPattern::new("*google.com").is_match("foo.google.com"));
        assert!(DomainWildcardPattern::new("*google.com").is_match("bargoogle.com"));
        assert!(!DomainWildcardPattern::new("*.google.com").is_match("google.com"));
        assert!(DomainWildcardPattern::new("host?.test").is_match("host1.test"));
        assert!(!DomainWildcardPattern::new("host?.test").is_match("host12.test"));
    }

    #[test]
    fn encrypted_parse_doh_doh3_dot_and_doq() {
        let list = parse_encrypted_list(Some(
            "tcp://dns.example:5353, https://cloudflare-dns.com/dns-query, tls://1.1.1.1, 8.8.8.8, quic://dns.example:8853, h3://dns.example/dns-query",
        ));
        assert_eq!(list.len(), 6);
        assert!(matches!(
            &list[0],
            EncryptedUpstream::Tcp { host, port }
                if host == "dns.example" && *port == 5353
        ));
        assert!(matches!(list[1], EncryptedUpstream::Doh { .. }));
        assert!(matches!(list[2], EncryptedUpstream::Dot { .. }));
        assert!(matches!(list[3], EncryptedUpstream::Dot { .. }));
        assert!(matches!(
            &list[4],
            EncryptedUpstream::Doq { host, port }
                if host == "dns.example" && *port == 8853
        ));
        assert!(matches!(
            &list[5],
            EncryptedUpstream::Doh3 { url }
                if url == "h3://dns.example/dns-query"
        ));
        assert!(matches!(
            parse_encrypted_list(Some("quic://[2001:db8::53]"))[0],
            EncryptedUpstream::Doq { ref host, port }
                if host == "2001:db8::53" && port == 853
        ));
        assert!(parse_encrypted_list(Some("quic://dns.example/path")).is_empty());
        assert!(parse_encrypted_list(Some("h3://mock-user@dns.example/dns-query")).is_empty());
    }

    #[test]
    fn dns_server_parse_separates_udp_and_tcp_endpoints() {
        let (plain, tcp, configured, use_system) = parse_dns_server_list(
            Some(
                "192.0.2.53, tcp://dns.example:5353, tcp://[2001:db8::53], https://doh.example.test/dns-query, h3://doh3.example.test/dns-query, tls://dot.example.test, quic://doq.example.test, system, [2001:db8::54]:53",
            ),
            false,
        );
        assert!(configured);
        assert!(use_system);
        assert_eq!(plain, ["192.0.2.53:53".parse().unwrap()]);
        assert!(matches!(
            &tcp[0],
            EncryptedUpstream::Tcp { host, port }
                if host == "dns.example" && *port == 5353
        ));
        assert!(matches!(
            &tcp[1],
            EncryptedUpstream::Tcp { host, port }
                if host == "2001:db8::53" && *port == 53
        ));
        assert!(
            matches!(&tcp[2], EncryptedUpstream::Doh { url } if url == "https://doh.example.test/dns-query")
        );
        assert!(
            matches!(&tcp[3], EncryptedUpstream::Doh3 { url } if url == "h3://doh3.example.test/dns-query")
        );
        assert!(matches!(&tcp[4], EncryptedUpstream::Dot { sni, .. } if sni == "dot.example.test"));
        assert!(
            matches!(&tcp[5], EncryptedUpstream::Doq { host, port } if host == "doq.example.test" && *port == 853)
        );
        let (_, invalid, configured, use_system) =
            parse_dns_server_list(Some("tcp://dns.example/path"), false);
        assert!(configured, "invalid TCP intent must remain fail-closed");
        assert!(invalid.is_empty());
        assert!(!use_system);
        assert!(parse_dns_server_list(None, false).3);

        let profile = parse_str(
            "[General]\ndns-server = 192.0.2.53, tcp://dns.example:5353\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = GeneralSettings::from_profile(&profile);
        let config = DnsConfig::from_general(&profile, &general);
        assert!(config.encrypted_configured);
        assert!(!config.use_system_resolvers);
        assert_eq!(config.servers, ["192.0.2.53:53".parse().unwrap()]);
        assert!(matches!(
            &config.encrypted[0],
            EncryptedUpstream::Tcp { host, port }
                if host == "dns.example" && *port == 5353
        ));
    }

    #[tokio::test]
    async fn explicit_dns_servers_do_not_fall_back_to_the_system_resolver() {
        let resolver = DnsResolver::new(DnsConfig {
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        });
        assert!(resolver.resolve("unresolved.example.test").await.is_empty());

        let resolver = DnsResolver::new(DnsConfig {
            use_system_resolvers: true,
            read_etc_hosts: false,
            ..Default::default()
        });
        assert!(!resolver.resolve("localhost").await.is_empty());
    }

    #[tokio::test]
    async fn system_address_lookup_is_bounded_and_deduplicated() {
        let answer = query_system_addresses("localhost", true).await.unwrap();
        assert!(!answer.ips.is_empty());
        for (index, address) in answer.ips.iter().enumerate() {
            assert!(!answer.ips[..index].contains(address));
        }
    }

    #[tokio::test]
    async fn tcp_dns_uses_rfc_framing_and_reuses_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut names = Vec::new();
            for _ in 0..2 {
                let query = read_dot_query(&mut stream).await;
                names.push(parse_dns_question(&query).unwrap().name);
                write_dot_response(&mut stream, &query).await;
            }
            names
        });
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Tcp {
                host: "tcp-dns.test".into(),
                port,
            }],
            encrypted_configured: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "tcp-dns.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        });

        for name in ["tcp-first.test", "tcp-second.test"] {
            let query = build_query(name, 1).unwrap();
            let addresses = resolver
                .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
                .await
                .unwrap();
            assert_eq!(
                addresses.ips,
                vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
            );
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap(),
            ["tcp-first.test", "tcp-second.test"]
        );
    }

    #[tokio::test]
    async fn tcp_dns_makes_udp_peer_bootstrap_only() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        let bootstrap_task = tokio::spawn(async move {
            let mut packet = [0u8; 512];
            let (length, peer) = bootstrap.recv_from(&mut packet).await.unwrap();
            let question = parse_dns_question(&packet[..length]).unwrap();
            let response = a_response(&packet[..length], Ipv4Addr::LOCALHOST);
            bootstrap.send_to(&response, peer).await.unwrap();
            let leaked =
                tokio::time::timeout(Duration::from_millis(150), bootstrap.recv_from(&mut packet))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .and_then(|(length, _)| parse_dns_question(&packet[..length]).ok())
                    .map(|question| question.name);
            (question.name, leaked)
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let query = read_dot_query(&mut stream).await;
                write_dot_response(&mut stream, &query).await;
            }
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Tcp {
                host: "tcp-dns.test".into(),
                port,
            }],
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });
        for name in ["tcp-target-first.test", "tcp-target-second.test"] {
            let result = resolver.query_diagnostic(name, 1, false).await.unwrap();
            assert_eq!(
                result.addresses,
                ["203.0.113.53".parse::<IpAddr>().unwrap()]
            );
        }
        server.await.unwrap();
        let (bootstrap_name, leaked) = bootstrap_task.await.unwrap();
        assert_eq!(bootstrap_name, "tcp-dns.test");
        assert_eq!(leaked, None, "target query leaked to UDP DNS: {leaked:?}");
    }

    #[tokio::test]
    async fn tcp_dns_follow_outbound_uses_dns_protocol_rule() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let query = read_dot_query(&mut stream).await;
            write_dot_response(&mut stream, &query).await;
            parse_dns_question(&query).unwrap().name
        });
        let resolver = outbound_resolver(
            DnsConfig {
                encrypted: vec![EncryptedUpstream::Tcp {
                    host: "tcp-dns.test".into(),
                    port,
                }],
                encrypted_configured: true,
                follow_outbound: true,
                read_etc_hosts: false,
                static_hosts: HashMap::from([(
                    "tcp-dns.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DNS,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;
        let query = build_query("tcp-policy.test", 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(server.await.unwrap(), "tcp-policy.test");
    }

    #[tokio::test]
    async fn doh3_posts_dns_messages_and_reuses_one_connection() {
        let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(serve_doh3_queries(endpoint, 2));
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Doh3 {
                url: format!("h3://doh3.test:{port}/dns-query"),
            }],
            encrypted_configured: true,
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([("doh3.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        });

        for name in ["doh3-first.test", "doh3-second.test"] {
            let query = build_query(name, 1).unwrap();
            let addresses = resolver
                .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
                .await
                .unwrap();
            assert_eq!(
                addresses.ips,
                vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
            );
        }
        let (names, _endpoint, _connection, _h3) =
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(names, ["doh3-first.test", "doh3-second.test"]);
    }

    #[tokio::test]
    async fn doh3_follow_outbound_uses_doh3_protocol_rule() {
        let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(serve_doh3_queries(endpoint, 1));
        let resolver = outbound_resolver(
            DnsConfig {
                encrypted: vec![EncryptedUpstream::Doh3 {
                    url: format!("h3://doh3.test:{port}/dns-query"),
                }],
                encrypted_configured: true,
                follow_outbound: true,
                skip_cert_verify: true,
                read_etc_hosts: false,
                static_hosts: HashMap::from([(
                    "doh3.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOH3,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;
        let query = build_query("doh3-policy.test", 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
        );
        let (names, _endpoint, _connection, _h3) =
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(names, ["doh3-policy.test"]);
    }

    #[tokio::test]
    async fn doq_uses_rfc_framing_and_reuses_one_connection() {
        let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(serve_doq_queries(endpoint, 2));
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Doq {
                host: "doq.test".into(),
                port,
            }],
            encrypted_configured: true,
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        });

        for name in ["doq-first.test", "doq-second.test"] {
            let query = build_query(name, 1).unwrap();
            let addresses = resolver
                .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
                .await
                .unwrap();
            assert_eq!(
                addresses.ips,
                vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
            );
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap(),
            ["doq-first.test", "doq-second.test"]
        );
    }

    #[tokio::test]
    async fn doq_rejects_an_untrusted_certificate() {
        let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            incoming.await
        });
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Doq {
                host: "doq.test".into(),
                port,
            }],
            encrypted_configured: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        });
        let query = build_query("doq-cert.test", 1).unwrap();
        let error = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("DoQ QUIC handshake"),
            "{error:#}"
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn doq_follow_outbound_uses_doq_protocol_rule() {
        let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(serve_doq_queries(endpoint, 1));
        let resolver = outbound_resolver(
            DnsConfig {
                encrypted: vec![EncryptedUpstream::Doq {
                    host: "doq.test".into(),
                    port,
                }],
                encrypted_configured: true,
                follow_outbound: true,
                skip_cert_verify: true,
                read_etc_hosts: false,
                static_hosts: HashMap::from([(
                    "doq.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOQ,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;
        let query = build_query("doq-policy.test", 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap(),
            ["doq-policy.test"]
        );
    }

    #[test]
    fn encrypted_off_does_not_enable_fail_closed_mode() {
        assert!(!encrypted_dns_is_explicitly_enabled("off"));
        assert!(!encrypted_dns_is_explicitly_enabled("  "));
        assert!(encrypted_dns_is_explicitly_enabled("quic://dns.example"));
    }

    #[tokio::test]
    async fn encrypted_failure_never_falls_back_to_plain_or_system_dns() {
        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plain_address = plain.local_addr().unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_address = closed.local_addr().unwrap();
        drop(closed);

        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            servers: vec![plain_address],
            failed_servers: vec![DnsFallbackUpstream::Udp(plain_address)],
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("http://{closed_address}/dns-query"),
            }],
            ..Default::default()
        });
        let result = resolver
            .query_diagnostic("no-plaintext-leak.invalid", 1, false)
            .await
            .unwrap();

        assert!(result.addresses.is_empty());
        assert!(
            result
                .steps
                .iter()
                .any(|step| step.stage == "encrypted" && step.status == "failed")
        );
        for stage in ["plain", "system", "failed-server"] {
            assert!(
                result
                    .steps
                    .iter()
                    .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
            );
        }
        let mut packet = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
                .await
                .is_err(),
            "target query leaked to the configured plain DNS server"
        );
    }

    #[tokio::test]
    async fn failed_server_runs_after_normal_chain_and_is_diagnostic() {
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_address = fallback.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = fallback.recv_from(&mut query).await.unwrap();
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 90));
            fallback.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            use_system_resolvers: false,
            ..Default::default()
        });

        let result = resolver
            .query_diagnostic("fallback-only.invalid", 1, false)
            .await
            .unwrap();
        assert_eq!(
            result.addresses,
            ["203.0.113.90".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(result.source, "failed-server");
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == "failed-server" && step.status == "success" })
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn normal_dns_success_skips_failed_server() {
        let normal = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let normal_address = normal.local_addr().unwrap();
        let normal_task = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = normal.recv_from(&mut query).await.unwrap();
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 91));
            normal.send_to(&response, peer).await.unwrap();
        });
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_address = fallback.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            tokio::time::timeout(Duration::from_millis(250), fallback.recv_from(&mut query)).await
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![normal_address],
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        let result = resolver
            .query_diagnostic("normal-first.invalid", 1, false)
            .await
            .unwrap();
        assert_eq!(result.source, "plain");
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == "failed-server" && step.status == "skipped" })
        );
        normal_task.await.unwrap();
        assert!(fallback_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn invalid_only_encrypted_config_never_leaks_to_plain_dns() {
        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plain_address = plain.local_addr().unwrap();
        let profile = parse_str(
            &format!(
                "[General]\ndns-server = {plain_address}\n\
                 encrypted-dns-server = quic://dns.example/dns-query, h3://dns.example/dns-query#fragment\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = GeneralSettings::from_profile(&profile);
        let config = DnsConfig::from_general(&profile, &general);
        assert!(config.encrypted_configured);
        assert!(config.encrypted.is_empty());
        let resolver = DnsResolver::new(config);

        let result = resolver
            .query_diagnostic("unsupported-only.invalid", 1, false)
            .await
            .unwrap();
        assert!(result.addresses.is_empty());
        assert!(
            result
                .steps
                .iter()
                .any(|step| step.stage == "encrypted" && step.status == "unavailable")
        );
        for stage in ["plain", "system"] {
            assert!(
                result
                    .steps
                    .iter()
                    .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
            );
        }
        let mut packet = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
                .await
                .is_err(),
            "invalid encrypted endpoint leaked the target query to plain DNS"
        );
    }

    #[tokio::test]
    async fn doh_endpoint_bootstrap_is_plain_but_target_query_follows_rules() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

        let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = doh.local_addr().unwrap().port();
        let doh_task = tokio::spawn(async move {
            let (mut stream, _) = doh.accept().await.unwrap();
            let query = read_http_request(&mut stream).await;
            assert_eq!(parse_dns_question(&query).unwrap().name, "answer.test");
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 19));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(&response).await.unwrap();
        });

        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                servers: vec![bootstrap_address],
                encrypted: vec![EncryptedUpstream::Doh {
                    url: format!("http://doh.test:{doh_port}/dns-query"),
                }],
                follow_outbound: true,
                ..Default::default()
            },
            "[Proxy Group]\nDnsRoute = select, REJECT, DIRECT\n\
             [Rule]\nPROTOCOL,DOH,DnsRoute\nFINAL,REJECT\n",
            Some(("DnsRoute", "DIRECT")),
        )
        .await;
        let result = resolver
            .query_diagnostic("answer.test", 1, false)
            .await
            .unwrap();

        assert_eq!(result.source, "encrypted");
        assert_eq!(
            result.addresses,
            vec!["203.0.113.19".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
        // Dropping the resolver closes the pooled DoH connection, which lets
        // the server-side connection finish.
        drop(resolver);
        doh_task.await.unwrap();
    }

    #[tokio::test]
    async fn doh_over_policy_negotiates_h2_with_an_h2_only_server() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

        let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];

        let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = doh.local_addr().unwrap().port();
        let doh_task = tokio::spawn(async move {
            let (stream, _) = doh.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config))
                .accept(stream)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(parse_dns_question(&query).unwrap().name, "h2-answer.test");
                    let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 20));
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(Bytes::from(response)))
                            .unwrap(),
                    )
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
                .unwrap();
        });

        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                servers: vec![bootstrap_address],
                encrypted: vec![EncryptedUpstream::Doh {
                    url: format!("https://doh.test:{doh_port}/dns-query"),
                }],
                follow_outbound: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;
        let result = resolver
            .query_diagnostic("h2-answer.test", 1, false)
            .await
            .unwrap();

        assert_eq!(result.source, "encrypted");
        assert_eq!(
            result.addresses,
            vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
        // Dropping the resolver closes the pooled DoH connection, which lets
        // the server-side connection finish.
        drop(resolver);
        doh_task.await.unwrap();
    }

    #[tokio::test]
    async fn pooled_dot_stall_reconnects_within_the_query_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = dot_test_acceptor();
        let server = tokio::spawn(async move {
            let (primary, _) = listener.accept().await.unwrap();
            let mut primary = acceptor.accept(primary).await.unwrap();

            let first = read_dot_query(&mut primary).await;
            write_dot_response(&mut primary, &first).await;

            // Accept the reused query but deliberately leave it unanswered,
            // modelling a connection that became half-open while pooled.
            let second = read_dot_query(&mut primary).await;
            let (retry, _) = listener.accept().await.unwrap();
            let mut retry = acceptor.accept(retry).await.unwrap();
            let retried = read_dot_query(&mut retry).await;
            assert_eq!(retried, second);
            write_dot_response(&mut retry, &retried).await;
        });

        let pool = DotPool::default();
        let first = build_query("first.test", 1).unwrap();
        let response = query_dot(&pool, address, "dot.test", &first, true)
            .await
            .unwrap();
        validate_dns_response(&first, &response).unwrap();

        let second = build_query("second.test", 1).unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(6),
            query_dot(&pool, address, "dot.test", &second, true),
        )
        .await
        .expect("pooled DoT retry exhausted the query budget")
        .unwrap();
        validate_dns_response(&second, &response).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dot_endpoint_uses_every_resolved_address_candidate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = dot_test_acceptor();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let query = read_dot_query(&mut stream).await;
            write_dot_response(&mut stream, &query).await;
        });

        let query = build_query("happy-eyeballs.test", 1).unwrap();
        let response = query_dot_endpoint(
            &DotPool::default(),
            "dot.test",
            port,
            "dot.test",
            &query,
            true,
            DialOptions {
                ipv6: true,
                timeout: Duration::from_secs(2),
                ..DialOptions::default()
            },
            ResolvedAddresses::resolved([
                "::1".parse::<IpAddr>().unwrap(),
                Ipv4Addr::LOCALHOST.into(),
            ]),
        )
        .await
        .unwrap();

        validate_dns_response(&query, &response).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dot_bootstrap_queries_both_address_families() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut query = [0_u8; 512];
                let (length, peer) = socket.recv_from(&mut query).await.unwrap();
                let query = &query[..length];
                let question = parse_dns_question(query).unwrap();
                let response = match question.qtype {
                    1 => a_response(query, Ipv4Addr::new(203, 0, 113, 9)),
                    28 => aaaa_response(query, "2001:db8::9".parse().unwrap()),
                    other => panic!("unexpected bootstrap qtype {other}"),
                };
                socket.send_to(&response, peer).await.unwrap();
            }
        });

        let started = Instant::now();
        let addresses = query_endpoint_addresses(address, "dot.test", true)
            .await
            .unwrap();
        let query_elapsed = started.elapsed();
        let server_result = server.await;
        assert!(
            server_result.is_ok(),
            "bootstrap test server failed: {server_result:?}"
        );
        assert_eq!(
            addresses.addresses().unwrap(),
            [
                "203.0.113.9".parse::<IpAddr>().unwrap(),
                "2001:db8::9".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(
            query_elapsed < Duration::from_secs(1),
            "dual-stack bootstrap took {query_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn dot_follow_outbound_preserves_same_policy_candidates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = dot_test_acceptor();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let query = read_dot_query(&mut stream).await;
            write_dot_response(&mut stream, &query).await;
        });

        let resolver = outbound_resolver(
            DnsConfig {
                encrypted: vec![EncryptedUpstream::Dot {
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    sni: "dot.test".into(),
                }],
                encrypted_configured: true,
                follow_outbound: true,
                read_etc_hosts: false,
                ipv6: true,
                static_hosts: HashMap::from([(
                    "dot.test".into(),
                    vec!["::1".parse().unwrap(), Ipv4Addr::LOCALHOST.into()],
                )]),
                skip_cert_verify: true,
                ..Default::default()
            },
            "[Rule]\nFINAL,DIRECT\n",
            None,
        )
        .await;
        let query = build_query("dot-answer.test", 1).unwrap();
        let result = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await;
        let server_result = server.await;
        assert!(
            server_result.is_ok(),
            "DoT test server failed: {server_result:?}"
        );
        let addresses = result.unwrap();

        assert_eq!(
            addresses.ips,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
        drop(resolver);
    }

    #[test]
    fn outbound_dns_pool_entries_are_isolated_by_policy_and_generation() {
        fn pooled_conn() -> OutboundDnsConn {
            let (local, _peer) = tokio::io::duplex(8);
            OutboundDnsConn::Dot(AnyStream::new(local))
        }
        let pool = OutboundDnsConnPool::default();
        // A routing change must not hand back a connection dialed through
        // the old outbound policy.
        pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
        assert!(pool.take("endpoint", "PROXY-B", 1).is_none());
        // Same policy but bumped group state (member switch) is stale too.
        pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
        assert!(pool.take("endpoint", "PROXY-A", 2).is_none());
        // Matching policy and generation reuses the connection.
        pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
        assert!(pool.take("endpoint", "PROXY-A", 1).is_some());
    }

    #[tokio::test]
    async fn ip_routed_doh_endpoint_reuses_the_pooled_connection() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        // Answers exactly one bootstrap: a redial would need a second one.
        let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

        let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

        let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = doh.local_addr().unwrap().port();
        // A single connection serves both queries; a redial would hang on
        // the never-accepted second connection and trip the timeout below.
        let doh_task = tokio::spawn(async move {
            let (stream, _) = doh.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 30));
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(Bytes::from(response)))
                            .unwrap(),
                    )
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
        });

        // The endpoint is routed by an IP rule: the bootstrap-free pool
        // lookup must reuse the recorded bootstrap IP to land on the same
        // policy the connection was pooled under.
        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                servers: vec![bootstrap_address],
                encrypted: vec![EncryptedUpstream::Doh {
                    url: format!("https://doh.test:{doh_port}/dns-query"),
                }],
                follow_outbound: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            "[Rule]\nIP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nFINAL,REJECT\n",
            None,
        )
        .await;

        for name in ["ip-routed-first.test", "ip-routed-second.test"] {
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                resolver.query_diagnostic(name, 1, false),
            )
            .await
            .expect("IP-routed DoH query must reuse the pooled connection")
            .unwrap();
            assert_eq!(
                result.addresses,
                vec!["203.0.113.30".parse::<IpAddr>().unwrap()]
            );
        }
        assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
        drop(resolver);
        doh_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pooled_doh_outbound_stall_redials_a_fresh_connection() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        // One bootstrap answer per dial: initial dial plus the redial.
        let bootstrap_task = tokio::spawn(async move {
            let mut names = Vec::new();
            for _ in 0..2 {
                let mut request = [0u8; 512];
                let (length, peer) = bootstrap.recv_from(&mut request).await.unwrap();
                let question = parse_dns_question(&request[..length]).unwrap();
                let response = a_response(&request[..length], Ipv4Addr::LOCALHOST);
                bootstrap.send_to(&response, peer).await.unwrap();
                names.push(question.name);
            }
            names
        });

        let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

        let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = doh.local_addr().unwrap().port();
        let doh_task = tokio::spawn(async move {
            // First connection answers one request, then stalls: a half-open
            // pooled connection.
            let (stream, _) = doh.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                            let query = request.into_body().collect().await.unwrap().to_bytes();
                            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 20));
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(hyper::StatusCode::OK)
                                    .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(response)))
                                    .unwrap(),
                            )
                        } else {
                            std::future::pending().await
                        }
                    }
                },
            );
            drop(tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service),
            ));

            // The redialed connection answers normally.
            let (stream, _) = doh.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 21));
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(Bytes::from(response)))
                            .unwrap(),
                    )
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
        });

        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                servers: vec![bootstrap_address],
                encrypted: vec![EncryptedUpstream::Doh {
                    url: format!("https://doh.test:{doh_port}/dns-query"),
                }],
                follow_outbound: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let first = resolver
            .query_diagnostic("stall-first.test", 1, false)
            .await
            .unwrap();
        assert_eq!(
            first.addresses,
            vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
        );
        // Different name (cache miss) reuses the pooled endpoint connection,
        // hits the stall, and must redial within the budget.
        let second = tokio::time::timeout(
            Duration::from_secs(10),
            resolver.query_diagnostic("stall-second.test", 1, false),
        )
        .await
        .expect("the stalled pooled DoH connection was not redialed in time")
        .unwrap();
        assert_eq!(
            second.addresses,
            vec!["203.0.113.21".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            bootstrap_task.await.unwrap(),
            vec!["doh.test".to_string(), "doh.test".to_string()],
            "bootstrap runs on the initial dial and the redial only"
        );
        drop(resolver);
        doh_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dropping_dot_pool_closes_its_idle_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = dot_test_acceptor();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let query = read_dot_query(&mut stream).await;
            write_dot_response(&mut stream, &query).await;
            let mut byte = [0u8; 1];
            stream.read(&mut byte).await
        });

        let pool = DotPool::default();
        let query = build_query("drop.test", 1).unwrap();
        query_dot(&pool, address, "dot.test", &query, true)
            .await
            .unwrap();
        drop(pool);

        let read = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("dropping the DoT pool left its connection open")
            .unwrap();
        assert!(
            matches!(read, Ok(0))
                || read.is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
        );
    }

    #[tokio::test]
    async fn dot_endpoint_uses_dot_rule_without_recursive_dns_fallback() {
        let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap_address = bootstrap.local_addr().unwrap();
        let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "dot.test"));

        let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_port = dot.local_addr().unwrap().port();
        let dot_task = tokio::spawn(async move {
            let (mut stream, _) = dot.accept().await.unwrap();
            let mut first = [0u8; 1];
            stream.read_exact(&mut first).await.unwrap();
            stream.write_all(b"not tls").await.unwrap();
            first[0]
        });

        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                servers: vec![bootstrap_address],
                encrypted: vec![EncryptedUpstream::Dot {
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dot_port),
                    sni: "dot.test".into(),
                }],
                follow_outbound: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOT,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;
        let result = resolver
            .query_diagnostic("dot-answer.test", 1, false)
            .await
            .unwrap();

        assert!(result.addresses.is_empty());
        assert_eq!(bootstrap_task.await.unwrap(), "dot.test");
        assert_eq!(dot_task.await.unwrap(), 22, "expected a TLS ClientHello");
        for stage in ["plain", "system"] {
            assert!(
                result
                    .steps
                    .iter()
                    .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
            );
        }
    }

    #[test]
    fn hijack_true_binds_53() {
        let config = parse_hijack_config(Some("true"));
        assert_eq!(config.binds.len(), 1);
        assert_eq!(config.binds[0].port(), 53);
        assert!(config.rules[0].matches("8.8.8.8:53".parse().unwrap()));
        assert!(!config.rules[0].matches("8.8.8.8:853".parse().unwrap()));
    }

    #[test]
    fn hijack_wildcard_and_exact_destinations_are_distinct() {
        let config = parse_hijack_config(Some("*:53,1.1.1.1:5353"));
        assert_eq!(config.binds.len(), 2);
        assert!(
            config
                .rules
                .iter()
                .any(|rule| rule.matches("9.9.9.9:53".parse().unwrap()))
        );
        assert!(
            config
                .rules
                .iter()
                .any(|rule| rule.matches("1.1.1.1:5353".parse().unwrap()))
        );
        assert!(
            !config
                .rules
                .iter()
                .any(|rule| rule.matches("9.9.9.9:5353".parse().unwrap()))
        );
    }

    #[test]
    fn hijack_concurrency_slots_are_bounded_and_released() {
        let permits = Arc::new(Semaphore::new(1));
        let first = try_hijack_permit(&permits).unwrap();
        assert!(try_hijack_permit(&permits).is_none());
        drop(first);
        assert!(try_hijack_permit(&permits).is_some());
    }

    #[tokio::test]
    async fn tcp_hijack_rejects_connections_at_the_limit_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let permits = Arc::new(Semaphore::new(1));
        let mut config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config.static_hosts.insert(
            "limit.test".into(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))],
        );
        let resolver = DnsResolver::new(config);
        let server = tokio::spawn(run_hijack_tcp(
            listener,
            Arc::clone(&resolver),
            Arc::clone(&permits),
        ));

        let first = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while permits.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let mut overflow = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut byte = [0u8; 1];
        let overflow_read = tokio::time::timeout(
            Duration::from_secs(1),
            AsyncReadExt::read(&mut overflow, &mut byte),
        )
        .await
        .expect("over-limit DNS connection remained open");
        assert!(
            matches!(overflow_read, Ok(0))
                || overflow_read.is_err_and(|error| {
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    )
                })
        );

        drop(first);
        tokio::time::timeout(Duration::from_secs(1), async {
            while permits.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let mut recovered = tokio::net::TcpStream::connect(address).await.unwrap();
        let query = build_query("limit.test", 1).unwrap();
        recovered
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        recovered.write_all(&query).await.unwrap();
        let response_length = recovered.read_u16().await.unwrap() as usize;
        let mut response = vec![0u8; response_length];
        recovered.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[response.len() - 4..], &[192, 0, 2, 9]);

        drop(recovered);
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn build_query_has_header() {
        let q = build_query("example.com", 1).unwrap();
        assert!(q.len() > 12);
        assert_eq!(&q[2..4], &0x0100u16.to_be_bytes());
    }

    fn large_static_resolver() -> Arc<DnsResolver> {
        let mut config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config.static_hosts.insert(
            "large.test".into(),
            (1..=80)
                .map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
                .collect(),
        );
        DnsResolver::new(config)
    }

    fn add_edns(mut query: Vec<u8>, payload_size: u16) -> Vec<u8> {
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.push(0);
        query.extend_from_slice(&41u16.to_be_bytes());
        query.extend_from_slice(&payload_size.to_be_bytes());
        query.extend_from_slice(&0u32.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query
    }

    #[tokio::test]
    async fn udp_hijack_truncates_large_legacy_answers_but_honors_edns() {
        let resolver = large_static_resolver();
        let query = build_query("large.test", 1).unwrap();
        let truncated = answer_udp_query(&resolver, &query, MAX_UDP_DNS_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        assert!(truncated.len() <= 512);
        assert_ne!(u16::from_be_bytes([truncated[2], truncated[3]]) & 0x0200, 0);
        assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);

        let edns = add_edns(query, MAX_UDP_DNS_PAYLOAD as u16);
        let full = answer_udp_query(&resolver, &edns, MAX_UDP_DNS_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        assert!(full.len() > 512);
        assert_eq!(u16::from_be_bytes([full[2], full[3]]) & 0x0200, 0);
        assert_eq!(u16::from_be_bytes([full[6], full[7]]), 80);
    }

    #[tokio::test]
    async fn tcp_hijack_frames_large_responses_and_reuses_connection() {
        let resolver = large_static_resolver();
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move { serve_hijack_tcp_stream(server, &resolver).await });
        let query = build_query("large.test", 1).unwrap();
        for _ in 0..2 {
            client
                .write_all(&(query.len() as u16).to_be_bytes())
                .await
                .unwrap();
            client.write_all(&query).await.unwrap();
            let length = client.read_u16().await.unwrap() as usize;
            let mut response = vec![0u8; length];
            client.read_exact(&mut response).await.unwrap();
            assert!(response.len() > 512);
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), 80);
        }
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn plain_dns_retries_truncated_udp_response_over_tcp() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(server).await.unwrap();
        let upstream = tokio::spawn(async move {
            let mut udp_query = [0_u8; 512];
            let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
            let udp_query = udp_query[..length].to_vec();
            let mut truncated = empty_response(&udp_query);
            let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
            truncated[2..4].copy_from_slice(&flags.to_be_bytes());
            udp.send_to(&truncated, peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let tcp_length = stream.read_u16().await.unwrap() as usize;
            let mut tcp_query = vec![0_u8; tcp_length];
            stream.read_exact(&mut tcp_query).await.unwrap();
            assert_eq!(tcp_query, udp_query);
            let response = a_response(&tcp_query, Ipv4Addr::new(203, 0, 113, 64));
            stream.write_u16(response.len() as u16).await.unwrap();
            stream.write_all(&response).await.unwrap();
        });

        assert_eq!(
            query_udp(server, "fallback.test", false).await.unwrap().ips,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 64))]
        );
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn plain_dns_retries_truncated_non_address_response_over_tcp() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(server).await.unwrap();
        let upstream = tokio::spawn(async move {
            let mut udp_query = [0_u8; 512];
            let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
            let udp_query = udp_query[..length].to_vec();
            let mut truncated = empty_response(&udp_query);
            let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
            truncated[2..4].copy_from_slice(&flags.to_be_bytes());
            udp.send_to(&truncated, peer).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let tcp_length = stream.read_u16().await.unwrap() as usize;
            let mut tcp_query = vec![0_u8; tcp_length];
            stream.read_exact(&mut tcp_query).await.unwrap();
            assert_eq!(tcp_query, udp_query);
            let mut response = empty_response(&tcp_query);
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[
                0xc0, 0x0c, // question-name pointer
                0x00, 0x10, // TXT
                0x00, 0x01, // IN
                0x00, 0x00, 0x00, 0x3c, // 60s TTL
                0x00, 0x04, // RDLENGTH
                0x03, b'o', b'k', b'!',
            ]);
            stream.write_u16(response.len() as u16).await.unwrap();
            stream.write_all(&response).await.unwrap();
            response
        });

        let query = build_query("relay.test", 16).unwrap();
        let response = udp_exchange_message(server, &query).await.unwrap();
        assert_eq!(response, upstream.await.unwrap());
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(&response[response.len() - 4..], &[3, b'o', b'k', b'!']);
    }

    #[tokio::test]
    async fn domain_server_overrides_normal_upstream_for_non_address_queries() {
        let domain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let domain_address = domain.local_addr().unwrap();
        let domain_task = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = domain.recv_from(&mut query).await.unwrap();
            let response = txt_response(&query[..length], b"domain-server");
            domain.send_to(&response, peer).await.unwrap();
            response
        });
        let normal = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let normal_address = normal.local_addr().unwrap();
        let normal_task = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            tokio::time::timeout(Duration::from_millis(250), normal.recv_from(&mut query)).await
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![normal_address],
            domain_servers: HashMap::from([("example.test".into(), vec![domain_address])]),
            read_etc_hosts: false,
            ..Default::default()
        });

        let query = build_query("child.example.test", 16).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(response, domain_task.await.unwrap());
        assert!(normal_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn address_query_transport_failure_returns_servfail() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
            let mut response = empty_response(&query[..length]);
            response[0] ^= 1;
            upstream.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            fake_ip_enabled: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        let query = build_query("transport-failure.example.test", 1).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn address_query_empty_upstream_answer_remains_nodata() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
            let response = empty_response(&query[..length]);
            upstream.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            fake_ip_enabled: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        let query = build_query("nodata.example.test", 1).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn encrypted_upstream_preserves_non_address_rcode_and_sections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; length];
            stream.read_exact(&mut query).await.unwrap();
            let mut response = empty_response(&query);
            response[3] = (response[3] & 0xf0) | 3;
            response[8..10].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[
                0xc0, 0x0c, // question-name pointer
                0x00, 0x02, // NS
                0x00, 0x01, // IN
                0x00, 0x00, 0x00, 0x3c, // 60s TTL
                0x00, 0x02, // compressed owner target
                0xc0, 0x0c,
            ]);
            stream.write_u16(response.len() as u16).await.unwrap();
            stream.write_all(&response).await.unwrap();
            response
        });
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Tcp {
                host: address.ip().to_string(),
                port: address.port(),
            }],
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let query = build_query("missing.example.test", 15).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(response, server.await.unwrap());
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 3);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
    }

    #[test]
    fn validates_dns_response_identity_and_question() {
        let query = build_query("example.com", 1).unwrap();
        let response = empty_response(&query);
        assert!(validate_dns_response(&query, &response).is_ok());

        let mut wrong_id = response.clone();
        wrong_id[0] ^= 1;
        assert!(validate_dns_response(&query, &wrong_id).is_err());

        let mut not_a_response = response.clone();
        not_a_response[2] &= 0x7f;
        assert!(validate_dns_response(&query, &not_a_response).is_err());

        let mut server_error = response.clone();
        server_error[3] = (server_error[3] & 0xf0) | 2;
        assert!(validate_dns_response(&query, &server_error).is_err());

        let mut wrong_question = empty_response(&build_query("attacker.example", 1).unwrap());
        wrong_question[0..2].copy_from_slice(&query[0..2]);
        assert!(validate_dns_response(&query, &wrong_question).is_err());

        let mut truncated = response;
        truncated[2] |= 0x02;
        assert!(validate_dns_response(&query, &truncated).is_err());
        assert!(validate_dns_response_message(&query, &truncated, true).unwrap());
    }

    #[test]
    fn malformed_dns_answers_are_rejected() {
        let query = build_query("example.com", 1).unwrap();
        let mut response = empty_response(&query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
        assert!(parse_answers(&response, 1).is_err());
    }

    #[test]
    fn address_answers_use_the_record_set_minimum_ttl() {
        let query = build_query("ttl.example", 1).unwrap();
        let mut response = empty_response(&query);
        response[6..8].copy_from_slice(&2u16.to_be_bytes());
        append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 10), 120);
        append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 11), 15);

        let answer = parse_answers(&response, 1).unwrap();
        assert_eq!(answer.ips.len(), 2);
        assert_eq!(answer.ttl, Some(Duration::from_secs(15)));
    }

    #[tokio::test]
    async fn stale_dns_cache_returns_immediately_and_refreshes_once() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let queries = Arc::new(AtomicU64::new(0));
        let server_queries = Arc::clone(&queries);
        let server = tokio::spawn(async move {
            let mut request = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
            server_queries.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let response =
                a_response_with_ttl(&request[..length], Ipv4Addr::new(203, 0, 113, 22), 30);
            upstream.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            read_etc_hosts: false,
            ..Default::default()
        });
        resolver.cache.write().await.insert(
            "stale.example".into(),
            CacheEntry {
                ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))],
                expires: Instant::now() - Duration::from_secs(1),
                last_access: AtomicU64::new(1),
            },
        );

        let (first, second) = tokio::join!(
            resolver.query_diagnostic("stale.example", 1, false),
            resolver.query_diagnostic("stale.example", 1, false),
        );
        for result in [first.unwrap(), second.unwrap()] {
            assert_eq!(result.source, "cache-stale");
            assert_eq!(
                result.addresses,
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))]
            );
        }
        assert_eq!(resolver.metrics().await.refreshing_entries, 1);
        server.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if resolver.metrics().await.refresh_successes_total == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert_eq!(queries.load(Ordering::Relaxed), 1);
        let refreshed = resolver
            .query_diagnostic("stale.example", 1, false)
            .await
            .unwrap();
        assert_eq!(refreshed.source, "cache");
        assert_eq!(
            refreshed.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
        );
        let metrics = resolver.metrics().await;
        assert_eq!(metrics.stale_cache_entries, 0);
        assert_eq!(metrics.refreshing_entries, 0);
        assert_eq!(metrics.refresh_successes_total, 1);
        assert_eq!(metrics.refresh_failures_total, 0);
    }

    #[tokio::test]
    async fn failed_dns_refresh_retains_the_stale_answer() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut request = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
            upstream
                .send_to(&empty_response(&request[..length]), peer)
                .await
                .unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            domain_servers: HashMap::from([(
                "failed-refresh.example".into(),
                vec![upstream_address],
            )]),
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });
        let stale_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 23));
        resolver.cache.write().await.insert(
            "failed-refresh.example".into(),
            CacheEntry {
                ips: vec![stale_address],
                expires: Instant::now() - Duration::from_secs(1),
                last_access: AtomicU64::new(1),
            },
        );

        let stale = resolver
            .query_diagnostic("failed-refresh.example", 1, false)
            .await
            .unwrap();
        assert_eq!(stale.addresses, vec![stale_address]);
        server.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if resolver.metrics().await.refresh_failures_total == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let retained = resolver.cache.read().await;
        assert_eq!(
            retained.get("failed-refresh.example").unwrap().ips,
            vec![stale_address]
        );
        drop(retained);
        let metrics = resolver.metrics().await;
        assert_eq!(metrics.stale_cache_entries, 1);
        assert_eq!(metrics.refreshing_entries, 0);
        assert_eq!(metrics.refresh_successes_total, 0);
        assert_eq!(metrics.refresh_failures_total, 1);
    }

    #[test]
    fn fake_ip_pool_is_bounded_and_recycles_expired_leases() {
        let now = Instant::now();
        let lease = Duration::from_secs(60);
        let mut pool = FakeIpPool::with_limits(2, lease);
        let first = pool
            .alloc_at("one.example", FakeIpFamily::Ipv4, now)
            .unwrap();
        let first_again = pool
            .alloc_at("one.example", FakeIpFamily::Ipv4, now)
            .unwrap();
        let second = pool
            .alloc_at("two.example", FakeIpFamily::Ipv4, now)
            .unwrap();

        assert!(matches!(first, FakeIpAllocation::New(_)));
        assert!(matches!(first_again, FakeIpAllocation::Existing(_)));
        assert_eq!(
            match first {
                FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
            },
            match first_again {
                FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
            }
        );
        assert_ne!(first, second);
        assert!(
            pool.alloc_at("three.example", FakeIpFamily::Ipv4, now)
                .is_none()
        );
        assert_eq!(pool.by_name.len(), 2);

        let later = now + lease + Duration::from_secs(1);
        let third = pool
            .alloc_at("three.example", FakeIpFamily::Ipv4, later)
            .unwrap();
        assert_eq!(pool.by_name.len(), 1);
        let third = match third {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };
        let first = match first {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };
        assert_eq!(pool.lookup_domain(third, later).unwrap(), "three.example");
        assert!(pool.lookup_domain(first, later).is_none());
    }

    #[test]
    fn fake_ip_pool_reallocates_expired_same_name_lease() {
        let now = Instant::now();
        let lease = Duration::from_secs(60);
        let mut pool = FakeIpPool::with_limits(2, lease);
        let first = pool
            .alloc_at("same.example.test", FakeIpFamily::Ipv4, now)
            .unwrap();
        let first = match first {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };

        let later = now + lease + Duration::from_secs(1);
        let second = pool
            .alloc_at("same.example.test", FakeIpFamily::Ipv4, later)
            .unwrap();
        assert!(matches!(second, FakeIpAllocation::New(_)));
        let second = match second {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };

        assert_ne!(first, second);
        assert!(pool.lookup_domain(first, later).is_none());
        assert_eq!(pool.lookup_domain(second, later), Some("same.example.test"));
        assert_eq!(pool.by_name.len(), 1);
        assert_eq!(pool.by_ip.len(), 1);
        assert_eq!(pool.expires.len(), 1);
    }

    #[test]
    fn fake_ip_pool_keeps_independent_ipv4_and_ipv6_leases() {
        let now = Instant::now();
        let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
        let ipv4 = match pool
            .alloc_at("dual.example", FakeIpFamily::Ipv4, now)
            .unwrap()
        {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };
        let ipv6 = match pool
            .alloc_at("dual.example", FakeIpFamily::Ipv6, now)
            .unwrap()
        {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        };
        assert_eq!(ipv4, "198.18.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(ipv6, "fd00:6152::2".parse::<IpAddr>().unwrap());
        assert_eq!(pool.lookup_domain(ipv4, now), Some("dual.example"));
        assert_eq!(pool.lookup_domain(ipv6, now), Some("dual.example"));
        assert_eq!(pool.by_name.len(), 2);
    }

    #[test]
    fn fake_ip_pool_restores_legacy_lease_without_reusing_reserved_range() {
        let now = Instant::now();
        let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
        let legacy = "198.18.0.2".parse::<IpAddr>().unwrap();
        pool.restore(
            vec![PersistedFakeIpLease {
                name: "legacy.example.test".into(),
                address: legacy,
                expires_at_unix: 160,
            }],
            now,
            100,
        );
        assert_eq!(pool.lookup_domain(legacy, now), Some("legacy.example.test"));

        let allocated = pool
            .alloc_at("fresh.example.test", FakeIpFamily::Ipv4, now)
            .unwrap();
        assert_eq!(
            allocated,
            FakeIpAllocation::New("198.18.1.1".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn fake_ip_answers_are_stable_per_query_family() {
        let resolver = DnsResolver::new(DnsConfig {
            ipv6: true,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });
        let ipv4 = resolver.resolve_for_client("dual.example", 1).await;
        let ipv6 = resolver.resolve_for_client("dual.example", 28).await;
        assert_eq!(ipv4, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(ipv6, vec!["fd00:6152::2".parse::<IpAddr>().unwrap()]);
        assert_eq!(resolver.resolve_for_client("dual.example", 1).await, ipv4);
        assert_eq!(resolver.resolve_for_client("dual.example", 28).await, ipv6);
    }

    #[tokio::test]
    async fn fake_ip_responder_limits_answers_to_client_transport_family() {
        let resolver = DnsResolver::new(DnsConfig {
            ipv6: true,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });

        let a_query = build_query("family.example.test", 1).unwrap();
        let a_over_ipv6 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv6))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([a_over_ipv6[6], a_over_ipv6[7]]), 0);

        let a_over_ipv4 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv4))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u16::from_be_bytes([a_over_ipv4[6], a_over_ipv4[7]]), 1);
        let answer_offset = parse_dns_question(&a_over_ipv4).unwrap().end;
        assert_eq!(
            u32::from_be_bytes(
                a_over_ipv4[answer_offset + 6..answer_offset + 10]
                    .try_into()
                    .unwrap()
            ),
            30
        );

        let aaaa_query = build_query("family.example.test", 28).unwrap();
        let aaaa_over_ipv4 =
            answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv4))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            u16::from_be_bytes([aaaa_over_ipv4[6], aaaa_over_ipv4[7]]),
            0
        );

        let aaaa_over_ipv6 =
            answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv6))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            u16::from_be_bytes([aaaa_over_ipv6[6], aaaa_over_ipv6[7]]),
            1
        );
    }

    #[test]
    fn dns_cache_evicts_least_recently_used_entries() {
        let now = Instant::now();
        let mut cache = HashMap::new();
        let mut eviction = CacheEvictionIndex::default();
        for (name, seconds, access) in [("one", 10, 1), ("two", 20, 2)] {
            insert_cache_entry(
                &mut cache,
                &mut eviction,
                name.to_string(),
                CacheEntry {
                    ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    expires: now + Duration::from_secs(seconds),
                    last_access: AtomicU64::new(access),
                },
                2,
            );
        }
        for access in 3..100 {
            cache["one"].last_access.store(access, Ordering::Relaxed);
            eviction.record(&cache, "one", access, 2);
        }
        assert!(eviction.oldest.len() <= 8);
        insert_cache_entry(
            &mut cache,
            &mut eviction,
            "three".into(),
            CacheEntry {
                ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                expires: now + Duration::from_secs(30),
                last_access: AtomicU64::new(100),
            },
            2,
        );
        assert_eq!(cache.len(), 2);
        assert!(cache.contains_key("one"));
        assert!(!cache.contains_key("two"));
        assert!(cache.contains_key("three"));
    }

    #[tokio::test]
    async fn diagnostic_reports_static_host_then_cache_without_upstream_details() {
        let mut config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config
            .static_hosts
            .insert("cached.test".into(), vec!["203.0.113.7".parse().unwrap()]);
        config.servers.push("192.0.2.53:53".parse().unwrap());
        let resolver = DnsResolver::new(config);

        let first = resolver
            .query_diagnostic("CACHED.TEST.", 1, false)
            .await
            .unwrap();
        assert_eq!(first.name, "cached.test");
        assert_eq!(first.source, "static-host");
        assert!(!first.cached);
        assert_eq!(
            first.addresses,
            vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
        );
        assert!(
            first
                .steps
                .iter()
                .any(|step| step.stage == "static-host" && step.status == "hit")
        );
        let serialized_steps = serde_json::to_string(&first.steps).unwrap();
        assert!(!serialized_steps.contains("192.0.2.53"));

        let second = resolver
            .query_diagnostic("cached.test", 1, false)
            .await
            .unwrap();
        assert_eq!(second.source, "cache");
        assert!(second.cached);
        assert!(
            second
                .steps
                .iter()
                .any(|step| step.stage == "cache" && step.status == "hit")
        );
    }

    #[tokio::test]
    async fn flush_clears_dns_cache_and_fake_ip_mappings() {
        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });
        resolver.cache.write().await.insert(
            "fake.test".into(),
            CacheEntry {
                ips: vec!["203.0.113.8".parse().unwrap()],
                expires: Instant::now() + DEFAULT_TTL,
                last_access: AtomicU64::new(1),
            },
        );

        let query = resolver
            .query_diagnostic("fake.test", 1, true)
            .await
            .unwrap();
        assert_eq!(query.source, "fake-ip");
        assert_eq!(
            query.addresses,
            vec!["198.18.1.1".parse::<IpAddr>().unwrap()]
        );
        let fake = query.addresses[0];
        assert_eq!(
            resolver.fake_ip_domain(fake).await.as_deref(),
            Some("fake.test")
        );

        let flushed = resolver.flush().await.expect("flush succeeds");
        assert_eq!(flushed.cache_entries_removed, 1);
        assert_eq!(flushed.fake_ip_entries_removed, 1);
        assert!(resolver.fake_ip_domain(fake).await.is_none());
        assert!(resolver.cache.read().await.is_empty());

        let aaaa = resolver
            .query_diagnostic("fake.test", 28, true)
            .await
            .unwrap();
        assert!(aaaa.addresses.is_empty());
        assert_eq!(aaaa.steps[0].stage, "fake-ip");
        assert_eq!(aaaa.steps[0].status, "aaaa-suppressed");
    }

    #[tokio::test]
    async fn network_change_clears_real_cache_but_preserves_fake_ip_leases() {
        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });
        resolver.cache.write().await.insert(
            "cached.example.test".into(),
            CacheEntry {
                ips: vec!["203.0.113.1".parse().unwrap()],
                expires: Instant::now() + Duration::from_secs(60),
                last_access: AtomicU64::new(1),
            },
        );
        let fake = resolver
            .allocate_fake_ip("fake.example.test", FakeIpFamily::Ipv4)
            .await
            .unwrap();
        let removed = resolver.invalidate_network_state().await;

        assert_eq!(removed, 1);
        assert!(resolver.cache.read().await.is_empty());
        assert_eq!(
            resolver.fake_ip_domain(fake).await.as_deref(),
            Some("fake.example.test")
        );
    }

    #[tokio::test]
    async fn fake_ip_answer_defers_upstream_until_real_resolution_is_needed() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let queries = Arc::new(AtomicU64::new(0));
        let server_queries = Arc::clone(&queries);
        let server = tokio::spawn(async move {
            let mut request = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
            server_queries.fetch_add(1, Ordering::Relaxed);
            let response = a_response(&request[..length], Ipv4Addr::new(203, 0, 113, 41));
            upstream.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });

        let fake = resolver.resolve_for_client("deferred.example", 1).await;
        assert_eq!(fake, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(queries.load(Ordering::Relaxed), 0);
        assert!(resolver.cache.read().await.is_empty());
        assert_eq!(
            resolver.fake_ip_domain(fake[0]).await.as_deref(),
            Some("deferred.example")
        );

        let real = resolver.resolve("deferred.example").await;
        assert_eq!(real, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))]);
        assert_eq!(queries.load(Ordering::Relaxed), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fake_ip_mapping_survives_resolver_restart_and_flush_removes_state() {
        let root = std::env::temp_dir().join(format!(
            "spike-fake-ip-resolver-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let profile = root.join("profile.conf");
        let state_root = root.join("state");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let store = FakeIpStore::open(&profile, &state_root).await;
        let config = DnsConfig {
            ipv6: true,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        };
        let first =
            DnsResolver::new_inner_persistent(config.clone(), None, Arc::clone(&store)).await;
        let allocated = first.resolve_for_client("persisted.example", 1).await;
        let allocated_ipv6 = first.resolve_for_client("persisted.example", 28).await;
        assert_eq!(allocated.len(), 1);
        assert_eq!(allocated_ipv6.len(), 1);
        drop(first);

        let restored = DnsResolver::new_inner_persistent(config, None, Arc::clone(&store)).await;
        assert_eq!(
            restored.resolve_for_client("persisted.example", 1).await,
            allocated
        );
        assert_eq!(
            restored.resolve_for_client("persisted.example", 28).await,
            allocated_ipv6
        );
        assert_eq!(
            restored.fake_ip_domain(allocated[0]).await.as_deref(),
            Some("persisted.example")
        );
        assert_eq!(
            restored
                .flush()
                .await
                .expect("flush succeeds")
                .fake_ip_entries_removed,
            2
        );
        assert!(store.snapshot().await.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn fake_ip_flush_reports_persistent_state_removal_failure() {
        let root = std::env::temp_dir().join(format!(
            "spike-fake-ip-flush-failure-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let profile = root.join("profile.conf");
        let state_root = root.join("state");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let store = FakeIpStore::open(&profile, &state_root).await;
        std::fs::create_dir_all(store.path.parent().unwrap()).unwrap();
        std::fs::create_dir(&store.path).unwrap();
        let resolver = DnsResolver::new_inner_persistent(
            DnsConfig {
                read_etc_hosts: false,
                fake_ip_enabled: true,
                ..Default::default()
            },
            None,
            Arc::clone(&store),
        )
        .await;

        let error = match resolver.flush().await {
            Ok(_) => panic!("persistent removal failure must be visible"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("clear persisted fake-IP state"));

        drop(resolver);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn corrupt_fake_ip_state_is_discarded_safely() {
        let root = std::env::temp_dir().join(format!(
            "spike-fake-ip-corrupt-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let profile = root.join("profile.conf");
        let state_root = root.join("state");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let store = FakeIpStore::open(&profile, &state_root).await;
        std::fs::create_dir_all(store.path.parent().unwrap()).unwrap();
        std::fs::write(&store.path, b"corrupt").unwrap();
        let store = FakeIpStore::open(&profile, &state_root).await;

        let resolver = DnsResolver::new_inner_persistent(
            DnsConfig {
                read_etc_hosts: false,
                fake_ip_enabled: true,
                ..Default::default()
            },
            None,
            store,
        )
        .await;
        assert_eq!(resolver.metrics().await.fake_ip_entries, 0);
        assert_eq!(
            resolver.resolve_for_client("fresh.example", 1).await.len(),
            1
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn fake_ip_diagnostic_reports_deferred_resolution() {
        let resolver = DnsResolver::new(DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });

        let query = resolver
            .query_diagnostic("deferred.example", 1, true)
            .await
            .unwrap();
        assert_eq!(query.source, "fake-ip");
        assert_eq!(query.addresses, ["198.18.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(query.steps.len(), 1);
        assert_eq!(query.steps[0].stage, "fake-ip");
        assert_eq!(query.steps[0].status, "allocated-deferred");
        assert!(resolver.cache.read().await.is_empty());
    }

    #[tokio::test]
    async fn concurrent_same_name_misses_share_one_upstream_flight() {
        let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dns_address = dns.local_addr().unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let server_counter = Arc::clone(&counter);
        let server = tokio::spawn(async move {
            let mut query = [0u8; 512];
            loop {
                let Ok((length, peer)) = dns.recv_from(&mut query).await else {
                    break;
                };
                server_counter.fetch_add(1, Ordering::Relaxed);
                // Hold the flight open long enough for all concurrent resolvers
                // to join the single in-flight resolution.
                tokio::time::sleep(Duration::from_millis(150)).await;
                let mut response = query[..length].to_vec();
                response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&60u32.to_be_bytes());
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&[203, 0, 113, 9]);
                dns.send_to(&response, peer).await.unwrap();
            }
        });
        let mut config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config
            .domain_servers
            .insert("shared.test".into(), vec![dns_address]);
        let resolver = DnsResolver::new(config);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let resolver = Arc::clone(&resolver);
            tasks.push(tokio::spawn(async move {
                resolver.resolve("shared.test").await
            }));
        }
        for task in tasks {
            assert_eq!(
                task.await.unwrap(),
                vec!["203.0.113.9".parse::<IpAddr>().unwrap()]
            );
        }
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(resolver);
        server.abort();
    }

    #[tokio::test]
    async fn cancelled_singleflight_leader_frees_its_inflight_entry() {
        // Socket stays open but nothing answers: the flight hangs until the
        // caller gives up.
        let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dns_address = dns.local_addr().unwrap();
        let mut config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config
            .domain_servers
            .insert("leak.test".into(), vec![dns_address]);
        let resolver = DnsResolver::new(config);

        let query = resolver.resolve("leak.test");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), query)
                .await
                .is_err(),
            "the silent upstream must keep the flight in progress"
        );
        // The drop guard cleans up asynchronously; a later query must be
        // able to start a fresh flight instead of joining a dead one.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(resolver.inflight.lock().await.is_empty());
        drop(resolver);
        drop(dns);
    }

    #[tokio::test]
    async fn closed_singleflight_joiner_retries_under_flight_limit() {
        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });
        let (sender, receiver) = tokio::sync::watch::channel(None);
        resolver.inflight.lock().await.insert(
            "closed-flight.test".into(),
            InflightEntry {
                slot: receiver,
                id: 11,
            },
        );
        drop(sender);

        let permits = Arc::clone(&resolver.inflight_permits)
            .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
            .await
            .unwrap();
        let task_resolver = Arc::clone(&resolver);
        let task = tokio::spawn(async move {
            task_resolver
                .resolve_upstream_singleflight("closed-flight.test")
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !task.is_finished(),
            "a joiner recovering from a closed flight must reacquire a permit"
        );
        assert!(resolver.inflight.lock().await.is_empty());

        drop(permits);
        let (_, joined) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("recovered flight should finish after admission")
            .unwrap();
        assert!(!joined);
    }

    #[tokio::test]
    async fn stale_singleflight_cleanup_does_not_remove_a_successor_entry() {
        let config = DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        let resolver = DnsResolver::new(config);
        // A successor flight has already taken over the entry (id 7).
        let (sender, receiver) = tokio::sync::watch::channel(None);
        resolver.inflight.lock().await.insert(
            "successor.test".into(),
            InflightEntry {
                slot: receiver,
                id: 7,
            },
        );
        // A late cleanup from the replaced flight (id 6) must leave it alone.
        drop(InflightCleanup {
            inflight: Arc::clone(&resolver.inflight),
            host: "successor.test".into(),
            id: 6,
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            resolver
                .inflight
                .lock()
                .await
                .get("successor.test")
                .map(|entry| entry.id),
            Some(7),
            "a stale cleanup must not evict the successor flight"
        );
        // The successor's own cleanup still removes it.
        drop(InflightCleanup {
            inflight: Arc::clone(&resolver.inflight),
            host: "successor.test".into(),
            id: 7,
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(resolver.inflight.lock().await.is_empty());
        drop(sender);
    }

    #[tokio::test]
    async fn query_started_before_flush_cannot_repopulate_real_ip_cache() {
        let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dns_address = dns.local_addr().unwrap();
        let (query_seen_tx, query_seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (length, peer) = dns.recv_from(&mut query).await.unwrap();
            query_seen_tx.send(()).unwrap();
            release_rx.await.unwrap();
            let mut response = query[..length].to_vec();
            response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&60u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&[192, 0, 2, 77]);
            dns.send_to(&response, peer).await.unwrap();
        });
        let mut config = DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        };
        config
            .domain_servers
            .insert("racing.test".into(), vec![dns_address]);
        let resolver = DnsResolver::new(config);
        let old_token = resolver.cache_token();
        let querying = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move { resolver.resolve("racing.test").await })
        };

        query_seen_rx.await.unwrap();
        resolver.flush().await.expect("flush succeeds");
        assert_ne!(resolver.cache_token(), old_token);
        release_tx.send(()).unwrap();
        assert_eq!(
            querying.await.unwrap(),
            vec!["192.0.2.77".parse::<IpAddr>().unwrap()]
        );
        assert!(resolver.cache.read().await.is_empty());
        server.await.unwrap();
    }

    #[test]
    fn diagnostic_query_name_validation_is_bounded_and_single_line() {
        assert_eq!(
            validate_query_name(" Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(validate_query_name("[2001:db8::1]").unwrap(), "2001:db8::1");
        for invalid in [
            "",
            ".",
            "bad/name.test",
            "bad\nname.test",
            "-bad.test",
            "bad-.test",
        ] {
            assert!(
                validate_query_name(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
        assert!(validate_query_name(&format!("{}.test", "a".repeat(64))).is_err());
        assert!(validate_query_name(&format!("{}.test", "a".repeat(250))).is_err());
    }

    #[test]
    fn special_system_hostnames_preserve_absolute_name_boundaries() {
        for host in ["printer", "service.local", "service.local."] {
            assert!(
                uses_system_hostname_resolver(host),
                "expected system resolution for {host:?}"
            );
        }
        for host in [
            "printer.",
            "service.example.test",
            "192.0.2.1",
            "2001:db8::1",
        ] {
            assert!(
                !uses_system_hostname_resolver(host),
                "unexpected system-only resolution for {host:?}"
            );
        }
    }

    #[tokio::test]
    async fn simple_hostname_uses_system_resolver_before_explicit_upstream() {
        let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![trap.local_addr().unwrap()],
            use_system_resolvers: false,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });

        let addresses = tokio::time::timeout(
            Duration::from_secs(2),
            resolver.resolve_for_client("localhost", 1),
        )
        .await
        .unwrap();
        assert!(addresses.iter().any(IpAddr::is_loopback));

        let mut query = [0_u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), trap.recv_from(&mut query))
                .await
                .is_err(),
            "simple hostname leaked to the explicit upstream"
        );
    }

    #[tokio::test]
    async fn trailing_dot_suppresses_simple_hostname_system_resolution() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
            assert_eq!(
                parse_dns_question(&query[..length]).unwrap().name,
                "single-label"
            );
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 61));
            upstream.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![address],
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        });

        assert_eq!(
            resolver.resolve("single-label.").await,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61))]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dual_stack_query_returns_partial_answer_after_family_grace() {
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            query_address_families(
                async {
                    Ok(AddressAnswer {
                        ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))],
                        ttl: Some(Duration::from_secs(60)),
                    })
                },
                std::future::pending::<Result<AddressAnswer>>(),
            ),
        )
        .await
        .expect("a successful family must not wait for the full query timeout")
        .unwrap();

        assert_eq!(result.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))]);
        assert_eq!(result.ttl, Some(Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn dual_stack_query_keeps_success_when_other_family_fails() {
        let result =
            query_address_families(async { Err(anyhow::anyhow!("A lookup failed")) }, async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok(AddressAnswer {
                    ips: vec![IpAddr::V6("2001:db8::62".parse().unwrap())],
                    ttl: Some(Duration::from_secs(30)),
                })
            })
            .await
            .unwrap();

        assert_eq!(result.ips, vec!["2001:db8::62".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn hijack_non_address_failure_returns_servfail() {
        let resolver = DnsResolver::new(DnsConfig {
            encrypted_configured: true,
            ..Default::default()
        });
        let query = build_query("example.com", 15).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
    }

    #[tokio::test]
    async fn dns_guards_block_svcb_and_application_dns_canary_without_upstream() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            tokio::time::timeout(Duration::from_millis(250), upstream.recv_from(&mut query)).await
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        });

        let svcb = build_query("service.example.test", 65).unwrap();
        let svcb_response = answer_query(&resolver, &svcb).await.unwrap().unwrap();
        assert_eq!(
            u16::from_be_bytes([svcb_response[2], svcb_response[3]]) & 0xf,
            4
        );
        assert_eq!(&svcb_response[6..12], &[0; 6]);

        for qtype in [1, 28, 65] {
            let canary = build_query("USE-APPLICATION-DNS.NET.", qtype).unwrap();
            let canary_response = answer_query(&resolver, &canary).await.unwrap().unwrap();
            assert_eq!(
                u16::from_be_bytes([canary_response[2], canary_response[3]]) & 0xf,
                3
            );
            assert_eq!(&canary_response[6..12], &[0; 6]);
        }
        assert!(upstream_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn allow_dns_svcb_relays_type_65_response() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
            let query = &query[..length];
            let mut response = empty_response(query);
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[
                0xc0, 0x0c, // question-name pointer
                0x00, 0x41, // HTTPS / type 65
                0x00, 0x01, // IN
                0x00, 0x00, 0x00, 0x3c, // 60s TTL
                0x00, 0x03, // priority + root target
                0x00, 0x01, 0x00,
            ]);
            upstream.send_to(&response, peer).await.unwrap();
            response
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![upstream_address],
            read_etc_hosts: false,
            fake_ip_enabled: true,
            allow_svcb: true,
            ..Default::default()
        });

        let query = build_query("service.example.test", 65).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_eq!(response, server.await.unwrap());
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    }

    #[tokio::test]
    async fn dns_pre_matching_distinguishes_reject_drop_and_no_drop() {
        let rules = "[Rule]\nDOMAIN,no-record.example.test,REJECT,pre-matching\nDOMAIN,drop.example.test,REJECT-DROP,pre-matching\nDOMAIN,sink.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                fake_ip_enabled: true,
                ..Default::default()
            },
            rules,
            None,
        )
        .await;

        let no_record = build_query("no-record.example.test", 1).unwrap();
        let response = answer_query(&resolver, &no_record).await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);

        let dropped = build_query("drop.example.test", 1).unwrap();
        assert!(answer_query(&resolver, &dropped).await.unwrap().is_none());

        let sink = build_query("sink.example.test", 1).unwrap();
        let response = answer_query(&resolver, &sink).await.unwrap().unwrap();
        assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
        assert!(resolver.fake.read().await.by_name.is_empty());

        let sink_txt = build_query("sink.example.test", 16).unwrap();
        let response = answer_query(&resolver, &sink_txt).await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[tokio::test]
    async fn dns_pre_matching_receives_client_address_metadata() {
        let rules = "[Rule]\n\
                     AND,((DOMAIN,source.example.test),(SRC-IP,192.0.2.0/24)),REJECT,pre-matching\n\
                     AND,((DOMAIN,port.example.test),(SRC-PORT,53000)),REJECT,pre-matching\n\
                     FINAL,DIRECT\n";
        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                fake_ip_enabled: true,
                ..Default::default()
            },
            rules,
            None,
        )
        .await;

        let source_query = build_query("source.example.test", 1).unwrap();
        let response = answer_udp_query_for_client(
            &resolver,
            &source_query,
            MAX_UDP_DNS_PAYLOAD,
            "192.0.2.55:5353".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);

        let allowed = answer_udp_query_for_client(
            &resolver,
            &source_query,
            MAX_UDP_DNS_PAYLOAD,
            "198.51.100.55:5353".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(u16::from_be_bytes([allowed[6], allowed[7]]), 1);

        let port_query = build_query("port.example.test", 1).unwrap();
        let response = answer_udp_query_for_client(
            &resolver,
            &port_query,
            MAX_UDP_DNS_PAYLOAD,
            "198.51.100.55:53000".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[tokio::test]
    async fn dns_reject_storm_upgrades_to_silent_drop_but_no_drop_does_not() {
        let rules = "[Rule]\nDOMAIN,storm.example.test,REJECT,pre-matching\nDOMAIN,retry.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
        let resolver = outbound_resolver(DnsConfig::default(), rules, None).await;

        let storm = build_query("storm.example.test", 1).unwrap();
        for _ in 0..49 {
            assert!(answer_query(&resolver, &storm).await.unwrap().is_some());
        }
        assert!(answer_query(&resolver, &storm).await.unwrap().is_none());

        let retry = build_query("retry.example.test", 1).unwrap();
        for _ in 0..100 {
            let response = answer_query(&resolver, &retry).await.unwrap().unwrap();
            assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
        }
    }

    #[tokio::test]
    async fn redir_host_answers_restore_real_targets_per_client() {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 17));
        let client = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 53000));
        let other_client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let resolver = DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            static_hosts: HashMap::from([("redir.example.test".into(), vec![address])]),
            ..Default::default()
        });
        let request = build_query("redir.example.test", 1).unwrap();
        let response =
            answer_query_for_client(&resolver, &request, Some(FakeIpFamily::Ipv4), Some(client))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 17]);

        let target = resolver.transparent_target(client.ip(), address).await;
        assert_eq!(target.host, "redir.example.test");
        assert_eq!(target.ip, Some(address));
        let unrelated = resolver.transparent_target(other_client, address).await;
        assert_eq!(unrelated.host, address.to_string());
        assert_eq!(resolver.metrics().await.real_ip_mappings, 1);
        assert_eq!(resolver.flush().await.unwrap().real_ip_mappings_removed, 1);
    }

    #[test]
    fn real_ip_domain_map_expires_and_evicts_oldest_entries() {
        let now = Instant::now();
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let mut mappings = RealIpDomainMap::default();
        let first = IpAddr::V6(Ipv6Addr::from(1_u128));
        mappings.remember(client, "first.example.test", &[first], now);
        assert_eq!(
            mappings.lookup(client, first, now).as_deref(),
            Some("first.example.test")
        );
        assert!(
            mappings
                .lookup(client, first, now + REAL_IP_MAPPING_TTL)
                .is_none()
        );

        for index in 1..=MAX_REAL_IP_MAPPINGS + 1 {
            mappings.remember(
                client,
                "bounded.example.test",
                &[IpAddr::V6(Ipv6Addr::from(index as u128))],
                now,
            );
        }
        assert_eq!(mappings.len(now), MAX_REAL_IP_MAPPINGS);
        assert!(
            mappings
                .lookup(client, IpAddr::V6(Ipv6Addr::from(1_u128)), now)
                .is_none()
        );
    }

    #[test]
    fn always_real_ip_respected() {
        let p = parse_str(
            "[General]\nalways-real-ip = *.local, example.com\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = crate::runtime::general::GeneralSettings::from_profile(&p);
        let cfg = DnsConfig::from_general(&p, &g);
        let dns = DnsResolver::new(cfg);
        assert!(dns.must_real_ip("foo.local", 0));
        assert!(dns.must_real_ip("example.com", 443));
        assert!(!dns.must_real_ip("google.com", 443));

        let all = parse_str(
            "[General]\nhijack-dns = *:53\nalways-real-ip = *\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = crate::runtime::general::GeneralSettings::from_profile(&all);
        let config = DnsConfig::from_general(&all, &general);
        assert_eq!(config.enhanced_mode(), "redir-host");
        assert!(!config.fake_ip_enabled);
    }

    #[test]
    fn domain_server_suffix_match() {
        let mut map = HashMap::new();
        map.insert(
            "corp.internal".into(),
            vec!["10.0.0.53:53".parse().unwrap()],
        );
        let s = domain_servers_for(&map, "app.svc.corp.internal").unwrap();
        assert_eq!(s[0].ip(), "10.0.0.53".parse::<IpAddr>().unwrap());
        assert!(domain_servers_for(&map, "example.com").is_none());
    }

    #[test]
    fn from_general_wires_encrypted_and_hijack() {
        let p = parse_str(
            "[General]\n\
             encrypted-dns-server = https://dns.example/dns-query, tls://1.1.1.1\n\
             encrypted-dns-skip-cert-verification = true\n\
             always-real-ip = *.lan\n\
             hijack-dns = 127.0.0.1:5353\n\
             dns-server = 8.8.8.8\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = crate::runtime::general::GeneralSettings::from_profile(&p);
        assert!(g.encrypted_dns_skip_cert_verify);
        let cfg = DnsConfig::from_general(&p, &g);
        assert_eq!(cfg.encrypted.len(), 2);
        assert!(cfg.encrypted_configured);
        assert!(cfg.skip_cert_verify);
        assert_eq!(cfg.hijack_binds.len(), 1);
        assert_eq!(cfg.hijack_binds[0].port(), 5353);
        assert!(cfg.fake_ip_enabled);
        assert!(cfg.always_real_ip.matches("a.lan", 0));
    }
}
