//! Typed `[General]` settings consumed by the runtime.
//!
//! Schema recognition lives in `profile::general`; this module turns known keys
//! into values the data plane actually uses. Unimplemented keys are still
//! accepted by the profile whitelist and simply ignored here until wired.

use crate::profile::{Entry, Profile};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// DNS endpoint used to verify that a policy can relay UDP datagrams.
///
/// The wire format is `hostname@IPv4`; probes always send an A query to port
/// 53 of the configured server address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeTarget {
    pub hostname: String,
    pub server: Ipv4Addr,
}

impl UdpProbeTarget {
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim().trim_matches('"');
        let (hostname, server) = value
            .split_once('@')
            .ok_or_else(|| "expected hostname@IPv4".to_string())?;
        if server.contains('@') {
            return Err("expected exactly one `@` separator".into());
        }

        let hostname = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if hostname.is_empty() || hostname.len() > 253 {
            return Err("hostname must contain 1 through 253 ASCII characters".into());
        }
        for label in hostname.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err("hostname contains an invalid DNS label length".into());
            }
            if label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err("hostname contains unsupported DNS label characters".into());
            }
        }
        let server = server
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| "DNS server must be an IPv4 address".to_string())?;
        Ok(Self { hostname, server })
    }
}

/// Surge `loglevel` values → tracing filter directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Verbose,
    #[default]
    Info,
    Notify,
    Warning,
}

impl LogLevel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "verbose" => Some(Self::Verbose),
            "info" => Some(Self::Info),
            "notify" => Some(Self::Notify),
            "warning" | "warn" => Some(Self::Warning),
            _ => None,
        }
    }

    /// EnvFilter directive when `RUST_LOG` is unset.
    pub fn env_filter(&self) -> &'static str {
        match self {
            // verbose: full debug for spike crates
            Self::Verbose => "spike=debug,warn",
            Self::Info => "info",
            // notify ≈ info but quieter on noisy deps
            Self::Notify => "spike=info,warn",
            Self::Warning => "warn",
        }
    }
}

/// One `skip-proxy` pattern (host, domain suffix, or CIDR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipPattern {
    /// Exact hostname (case-insensitive), e.g. `localhost`.
    Exact(String),
    /// Domain suffix: `*.local` or bare `local` style suffix match on labels.
    /// Stored without leading `*.`
    DomainSuffix(String),
    /// IPv4/IPv6 CIDR, e.g. `192.168.0.0/16`.
    Cidr { addr: IpAddr, prefix: u8 },
    /// Single IP address.
    Ip(IpAddr),
}

impl SkipPattern {
    pub fn parse(token: &str) -> Option<Self> {
        let t = token.trim();
        if t.is_empty() {
            return None;
        }
        // CIDR
        if let Some((ip, pref)) = t.split_once('/')
            && let (Ok(addr), Ok(prefix)) = (ip.trim().parse::<IpAddr>(), pref.trim().parse::<u8>())
        {
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if prefix <= max {
                return Some(Self::Cidr { addr, prefix });
            }
        }
        // Bare IP
        if let Ok(ip) = t.parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        // Wildcard domain: *.example.com or *.local
        if let Some(rest) = t.strip_prefix("*.") {
            let rest = rest.trim_end_matches('.').to_ascii_lowercase();
            if !rest.is_empty() {
                return Some(Self::DomainSuffix(rest));
            }
        }
        // Exact host / domain
        Some(Self::Exact(t.trim_end_matches('.').to_ascii_lowercase()))
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.');
        match self {
            Self::Exact(e) => host.eq_ignore_ascii_case(e),
            Self::DomainSuffix(suf) => {
                let h = host.to_ascii_lowercase();
                h == *suf || h.ends_with(&format!(".{suf}"))
            }
            Self::Ip(ip) => host.parse::<IpAddr>().map(|h| h == *ip).unwrap_or(false),
            Self::Cidr { addr, prefix } => host
                .parse::<IpAddr>()
                .map(|h| ip_in_cidr(h, *addr, *prefix))
                .unwrap_or(false),
        }
    }

    /// Canonical spelling used when exposing the effective profile back to hosts.
    pub fn to_config_string(&self) -> String {
        match self {
            Self::Exact(value) => value.clone(),
            Self::DomainSuffix(value) => format!("*.{value}"),
            Self::Cidr { addr, prefix } => format!("{addr}/{prefix}"),
            Self::Ip(value) => value.to_string(),
        }
    }
}

fn ip_in_cidr(host: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (host, network) {
        (IpAddr::V4(h), IpAddr::V4(n)) => {
            let h = u32::from(h);
            let n = u32::from(n);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix.min(32));
            (h & mask) == (n & mask)
        }
        (IpAddr::V6(h), IpAddr::V6(n)) => {
            let h = u128::from(h);
            let n = u128::from(n);
            if prefix == 0 {
                return true;
            }
            let shift = 128 - prefix.min(128) as u32;
            let mask = if shift == 128 { 0 } else { u128::MAX << shift };
            (h & mask) == (n & mask)
        }
        _ => false,
    }
}

/// Surge-style host list entry: optional port, optional `-` exclusion.
///
/// Examples: `example.com`, `*.local:80`, `-bad.com`, `<ip-address>:0`, `*:443`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostListEntry {
    pub exclude: bool,
    /// None = any host when pattern is `*`
    pub pattern: SkipPattern,
    /// None = any port; Some(0) = any port (Surge `:0`)
    pub port: Option<u16>,
}

impl HostListEntry {
    pub fn parse(token: &str) -> Option<Self> {
        let mut t = token.trim();
        if t.is_empty() {
            return None;
        }
        let exclude = t.starts_with('-');
        if exclude {
            t = t[1..].trim();
        }
        if let Some((token, port)) = split_special_host_token(t) {
            return Some(Self {
                exclude,
                pattern: SkipPattern::Exact(token),
                port,
            });
        }
        // host:port split — careful with IPv6 [addr]:port
        let (host_part, port) = if let Some(rest) = t.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let host = &rest[..end];
                let after = &rest[end + 1..];
                let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
                (host, port)
            } else {
                (t, None)
            }
        } else if let Some((h, p)) = t.rsplit_once(':') {
            if p.chars().all(|c| c.is_ascii_digit()) {
                (h, p.parse().ok())
            } else {
                (t, None)
            }
        } else {
            (t, None)
        };
        if host_part == "*" {
            return Some(Self {
                exclude,
                pattern: SkipPattern::Exact("*".into()),
                port,
            });
        }
        let pattern = SkipPattern::parse(host_part)?;
        Some(Self {
            exclude,
            pattern,
            port,
        })
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        if let Some(p) = self.port
            && p != 0
            && p != port
        {
            return false;
        }
        match &self.pattern {
            SkipPattern::Exact(e) if e == "*" => true,
            SkipPattern::Exact(e) if special_host_token_matches(e, host) => true,
            other => other.matches(host),
        }
    }
}

/// Ordered host list: first matching non-exclude wins; exclude cancels.
#[derive(Debug, Clone, Default)]
pub struct HostList {
    pub entries: Vec<HostListEntry>,
}

impl HostList {
    pub fn parse(v: &str) -> Self {
        let entries = v.split(',').filter_map(HostListEntry::parse).collect();
        Self { entries }
    }

    pub fn matches(&self, host: &str, port: u16) -> bool {
        let mut included = false;
        for e in &self.entries {
            if e.matches_host_port(host, port) {
                if e.exclude {
                    return false;
                }
                included = true;
            }
        }
        included
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether every hostname and port is included without an exclusion.
    pub fn covers_all(&self) -> bool {
        self.entries.iter().all(|entry| !entry.exclude)
            && self.entries.iter().any(|entry| {
                matches!(&entry.pattern, SkipPattern::Exact(value) if value == "*")
                    && entry.port.is_none_or(|port| port == 0)
            })
    }
}

fn split_special_host_token(token: &str) -> Option<(String, Option<u16>)> {
    let (name, port) = if let Some((name, port)) = token.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            (name, port.parse().ok())
        } else {
            (token, None)
        }
    } else {
        (token, None)
    };
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "<ip-address>" | "<ipv4-address>" | "<ipv6-address>" | "<simple-hostname>"
    )
    .then_some((name, port))
}

pub(crate) fn special_host_token_matches(token: &str, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    match token {
        "<ip-address>" => host.parse::<IpAddr>().is_ok(),
        "<ipv4-address>" => host.parse::<Ipv4Addr>().is_ok(),
        "<ipv6-address>" => host.parse::<std::net::Ipv6Addr>().is_ok(),
        "<simple-hostname>" => is_simple_hostname(host),
        _ => false,
    }
}

fn is_simple_hostname(host: &str) -> bool {
    !host.is_empty() && !host.contains('.') && host.parse::<IpAddr>().is_err()
}

/// Parsed `http-api` / `external-controller-access` bind string.
///
/// Forms: `password@host:port`, `host:port`, or bare `port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerAccess {
    pub password: Option<String>,
    pub host: String,
    pub port: u16,
}

impl ControllerAccess {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        // password@rest; an empty password leaves the controller unauthenticated.
        let (password, rest) = if let Some((pw, rest)) = raw.split_once('@') {
            (Some(pw.to_string()).filter(|pw| !pw.is_empty()), rest)
        } else {
            (None, raw)
        };
        // host:port or port
        if let Some((h, p)) = rest.rsplit_once(':') {
            let port: u16 = p.parse().ok()?;
            let host = if h.is_empty() {
                "127.0.0.1".into()
            } else {
                h.to_string()
            };
            Some(Self {
                password,
                host,
                port,
            })
        } else {
            let port: u16 = rest.parse().ok()?;
            Some(Self {
                password,
                host: "127.0.0.1".into(),
                port,
            })
        }
    }
}

/// Surge-compatible fallback for a selected policy that cannot relay UDP.
///
/// Surge Mac 6.0 changed the default to `REJECT` so an unsupported proxy does
/// not unexpectedly disclose the destination through a direct socket.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UdpPolicyNotSupportedBehaviour {
    Direct,
    #[default]
    Reject,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GlobalBlockQuicMode {
    #[default]
    PerPolicy,
    AllProxy,
    All,
    AlwaysAllow,
}

impl GlobalBlockQuicMode {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "per-policy" => Some(Self::PerPolicy),
            "all-proxy" => Some(Self::AllProxy),
            "all" => Some(Self::All),
            "always-allow" => Some(Self::AlwaysAllow),
            _ => None,
        }
    }

    pub(crate) fn action(self, leaf: &crate::runtime::policy::LeafPolicy) -> QuicAction {
        use crate::runtime::outbound::{BlockQuicMode, Outbound};
        match self {
            Self::All => QuicAction::Block,
            Self::AlwaysAllow => QuicAction::Allow,
            Self::AllProxy if !matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) => {
                QuicAction::Block
            }
            Self::AllProxy => QuicAction::Allow,
            Self::PerPolicy => match leaf.block_quic {
                BlockQuicMode::On => QuicAction::Block,
                BlockQuicMode::Off => QuicAction::Allow,
                BlockQuicMode::Adaptive => QuicAction::Adaptive,
                BlockQuicMode::Auto if leaf.outbound.quic_forwarding_suitable() => {
                    QuicAction::Allow
                }
                BlockQuicMode::Auto if leaf.outbound.udp_capable() => QuicAction::Adaptive,
                BlockQuicMode::Auto => QuicAction::Block,
            },
        }
    }
}

/// What the transparent UDP path does with a QUIC flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuicAction {
    Allow,
    Block,
    /// Decided per hostname by [`crate::runtime::adaptive_quic`].
    Adaptive,
}

impl UdpPolicyNotSupportedBehaviour {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "direct" => Some(Self::Direct),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
        }
    }
}

impl std::fmt::Display for UdpPolicyNotSupportedBehaviour {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Runtime view of `[General]`.
#[derive(Debug, Clone)]
pub struct GeneralSettings {
    pub loglevel: LogLevel,
    /// Whether `skip-proxy` bypasses rule matching and goes DIRECT.
    /// Disabled only by the explicit runtime CLI override.
    pub skip_proxy_enabled: bool,
    /// Hosts that bypass rule matching and go DIRECT.
    pub skip_proxy: Vec<SkipPattern>,
    /// Parsed desktop system-proxy setting; it does not affect routing.
    pub exclude_simple_hostnames: bool,
    /// Whether the desktop host also manages the system SOCKS proxy.
    pub set_system_socks_proxy: bool,
    /// Prefer `http-api` when both are set.
    pub http_api: Option<ControllerAccess>,
    pub external_controller: Option<ControllerAccess>,
    /// Serve the TCP control API over TLS using the configured MITM CA.
    pub http_api_tls: bool,
    /// Serve a minimal HTML dashboard at `GET /` on the control API.
    pub http_api_web_dashboard: bool,
    /// When true, only accept clients from loopback / private LAN ranges.
    pub proxy_restricted_to_lan: bool,
    /// LAN restriction for transparent gateway clients.
    pub gateway_restricted_to_lan: bool,
    /// When true, HTTP (non-CONNECT) REJECT responses include a small HTML body.
    pub show_error_page_for_reject: bool,
    /// When true, HTTP dial failures (502) include a small HTML body.
    pub show_error_page: bool,
    /// When false, outbound connects prefer/only use IPv4 addresses.
    pub ipv6: bool,
    /// Default URL for url-test / fallback probes.
    pub proxy_test_url: String,
    /// Fallback internet test URL (used when `proxy-test-url` unset).
    pub internet_test_url: Option<String>,
    /// Probe timeout (supports fractional seconds).
    pub test_timeout: Duration,
    /// iOS-style LAN share: bind extra listeners on `0.0.0.0`.
    pub allow_wifi_access: bool,
    pub wifi_access_http_port: Option<u16>,
    pub wifi_access_socks5_port: Option<u16>,
    /// Optional `user:password` for Wi‑Fi HTTP proxy basic auth.
    pub wifi_access_http_auth: Option<(String, String)>,
    /// Prefer `/etc/hosts` (or Windows hosts) mappings before system DNS.
    pub read_etc_hosts: bool,
    /// Replace proxied destination hostnames with a matching local `[Host]`
    /// IP address. Resolver and alias mappings remain DNS-only.
    pub use_local_host_item_for_proxy: bool,
    /// When true, keep hop-by-hop headers on absolute-form HTTP forwards.
    pub full_header_mode: bool,
    /// Global runtime switch for URL/header/body rewrites and Map Local.
    /// MITM decryption remains independently controlled by `[MITM] enabled`.
    pub http_rewrite_enabled: bool,
    /// Disable protocol sniffing / force raw TCP for matching hosts (host list).
    pub always_raw_tcp_hosts: HostList,
    /// Substring keywords that force raw TCP (Mac).
    pub always_raw_tcp_keywords: Vec<String>,
    /// Force HTTP engine for matching hosts (host list).
    pub force_http_engine_hosts: HostList,
    pub block_quic: GlobalBlockQuicMode,
    /// Fallback when a resolved proxy leaf cannot carry UDP.
    pub udp_policy_not_supported_behaviour: UdpPolicyNotSupportedBehaviour,
    /// Prioritize UDP replies over TCP egress on the shared Linux TUN writer.
    pub udp_priority: bool,
    /// Forward captured ICMP echo traffic directly instead of dropping it.
    pub icmp_forwarding: bool,
    /// Default DNS round-trip endpoint for UDP relay health checks.
    pub proxy_test_udp: Option<UdpProbeTarget>,
    pub geoip_maxmind_url: Option<String>,
    pub asn_maxmind_url: Option<String>,
    pub(crate) geoip_maxmind_module: Option<String>,
    pub(crate) asn_maxmind_module: Option<String>,
    pub disable_geoip_db_auto_update: bool,
    pub always_real_ip: HostList,
    pub dns_server: Option<String>,
    /// Plain DNS endpoints tried only after the normal non-encrypted resolver
    /// chain returns no usable address.
    pub dns_failed_server: Option<String>,
    pub encrypted_dns_server: Option<String>,
    pub encrypted_dns_follow_outbound_mode: bool,
    /// Skip TLS certificate verification for DoH/DoT/DoQ.
    pub encrypted_dns_skip_cert_verify: bool,
    /// Permit SVCB/HTTPS (type 65) answers instead of forcing A/AAAA fallback.
    pub allow_dns_svcb: bool,
    pub hijack_dns: Option<String>,
    pub bypass_tun: Option<String>,
    pub tun_excluded_routes: Option<String>,
    pub tun_included_routes: Option<String>,
    pub replica: bool,
    /// Keys present in conf that are platform UI / intentionally no-op for CLI.
    pub platform_noop_keys: Vec<String>,
    /// Process-local, bounded REJECT frequency state shared by all inbounds.
    pub(crate) reject_tracker: Arc<crate::runtime::reject::RejectTracker>,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            loglevel: LogLevel::Info,
            skip_proxy_enabled: true,
            skip_proxy: Vec::new(),
            exclude_simple_hostnames: false,
            set_system_socks_proxy: true,
            http_api: None,
            external_controller: None,
            http_api_tls: false,
            http_api_web_dashboard: false,
            proxy_restricted_to_lan: false,
            gateway_restricted_to_lan: true,
            show_error_page_for_reject: false,
            show_error_page: false,
            ipv6: false, // Surge default is off
            proxy_test_url: "http://www.gstatic.com/generate_204".into(),
            internet_test_url: None,
            test_timeout: Duration::from_secs(5),
            allow_wifi_access: false,
            wifi_access_http_port: None,
            wifi_access_socks5_port: None,
            wifi_access_http_auth: None,
            read_etc_hosts: true, // Surge Mac default is true
            use_local_host_item_for_proxy: false,
            full_header_mode: false,
            http_rewrite_enabled: true,
            always_raw_tcp_hosts: HostList::default(),
            always_raw_tcp_keywords: Vec::new(),
            force_http_engine_hosts: HostList::default(),
            block_quic: GlobalBlockQuicMode::default(),
            udp_policy_not_supported_behaviour: UdpPolicyNotSupportedBehaviour::default(),
            udp_priority: true,
            icmp_forwarding: true,
            proxy_test_udp: None,
            geoip_maxmind_url: None,
            asn_maxmind_url: None,
            geoip_maxmind_module: None,
            asn_maxmind_module: None,
            disable_geoip_db_auto_update: false,
            always_real_ip: HostList::default(),
            dns_server: None,
            dns_failed_server: None,
            encrypted_dns_server: None,
            encrypted_dns_follow_outbound_mode: false,
            encrypted_dns_skip_cert_verify: false,
            allow_dns_svcb: false,
            hijack_dns: None,
            bypass_tun: None,
            tun_excluded_routes: None,
            tun_included_routes: None,
            replica: false,
            platform_noop_keys: Vec::new(),
            reject_tracker: Arc::new(crate::runtime::reject::RejectTracker::default()),
        }
    }
}

impl GeneralSettings {
    /// Effective control API endpoint: `http-api` wins over `external-controller-access`.
    pub fn controller(&self) -> Option<&ControllerAccess> {
        match self.controller_source()? {
            "http-api" => self.http_api.as_ref(),
            _ => self.external_controller.as_ref(),
        }
    }

    pub fn controller_source(&self) -> Option<&'static str> {
        if self.http_api.is_some() {
            Some("http-api")
        } else if self.external_controller.is_some() {
            Some("external-controller-access")
        } else {
            None
        }
    }
}

impl GeneralSettings {
    pub(crate) fn transparent_udp_quic_action(
        &self,
        protocol: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
    ) -> QuicAction {
        if protocol.eq_ignore_ascii_case("QUIC") {
            self.block_quic.action(leaf)
        } else {
            QuicAction::Allow
        }
    }

    pub fn from_profile(profile: &Profile) -> Self {
        let mut s = Self::default();
        let Some(section) = profile.first_section("General") else {
            return s;
        };
        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            let v = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "loglevel" => {
                    if let Some(level) = LogLevel::parse(v) {
                        s.loglevel = level;
                    } else {
                        warn!(value = %v, "unknown [General] loglevel; using info");
                    }
                }
                "skip-proxy" => {
                    s.skip_proxy = parse_skip_proxy_list(v);
                }
                "exclude-simple-hostnames" => {
                    if let Some(b) = parse_bool(v) {
                        s.exclude_simple_hostnames = b;
                    }
                }
                "set-system-socks-proxy" => {
                    if let Some(enabled) = parse_bool(v) {
                        s.set_system_socks_proxy = enabled;
                    }
                    s.platform_noop_keys.push(key.to_ascii_lowercase());
                }
                "http-api" => {
                    s.http_api = ControllerAccess::parse(v);
                }
                "external-controller-access" => {
                    s.external_controller = ControllerAccess::parse(v);
                }
                "http-api-tls" => {
                    if let Some(enabled) = parse_bool(v) {
                        s.http_api_tls = enabled;
                    }
                }
                "http-api-web-dashboard" => {
                    if let Some(b) = parse_bool(v) {
                        s.http_api_web_dashboard = b;
                    }
                }
                "proxy-restricted-to-lan" => {
                    if let Some(b) = parse_bool(v) {
                        s.proxy_restricted_to_lan = b;
                    }
                }
                "gateway-restricted-to-lan" => {
                    if let Some(b) = parse_bool(v) {
                        s.gateway_restricted_to_lan = b;
                    }
                }
                "show-error-page-for-reject" => {
                    if let Some(b) = parse_bool(v) {
                        s.show_error_page_for_reject = b;
                    }
                }
                "show-error-page" => {
                    if let Some(b) = parse_bool(v) {
                        s.show_error_page = b;
                    }
                }
                "http-rewrite-enabled" => {
                    if let Some(b) = parse_bool(v) {
                        s.http_rewrite_enabled = b;
                    }
                }
                "ipv6" => {
                    if let Some(b) = parse_bool(v) {
                        s.ipv6 = b;
                    }
                }
                "proxy-test-url" => {
                    if !v.is_empty() {
                        s.proxy_test_url = v.to_string();
                    }
                }
                "internet-test-url" => {
                    if !v.is_empty() {
                        s.internet_test_url = Some(v.to_string());
                    }
                }
                "test-timeout" => {
                    if let Some(d) = parse_duration_secs(v) {
                        s.test_timeout = d;
                    }
                }
                "allow-wifi-access" => {
                    if let Some(b) = parse_bool(v) {
                        s.allow_wifi_access = b;
                    }
                }
                "wifi-access-http-port" => {
                    if let Ok(p) = v.parse() {
                        s.wifi_access_http_port = Some(p);
                    }
                }
                "wifi-access-socks5-port" => {
                    if let Ok(p) = v.parse() {
                        s.wifi_access_socks5_port = Some(p);
                    }
                }
                "wifi-access-http-auth" => {
                    if let Some((u, p)) = v.split_once(':') {
                        s.wifi_access_http_auth = Some((u.to_string(), p.to_string()));
                    }
                }
                "read-etc-hosts" => {
                    if let Some(b) = parse_bool(v) {
                        s.read_etc_hosts = b;
                    }
                }
                "use-local-host-item-for-proxy" => {
                    if let Some(b) = parse_bool(v) {
                        s.use_local_host_item_for_proxy = b;
                    }
                }
                "full-header-mode" => {
                    if let Some(b) = parse_bool(v) {
                        s.full_header_mode = b;
                    }
                }
                "always-raw-tcp-hosts" => {
                    s.always_raw_tcp_hosts = HostList::parse(v);
                }
                "always-raw-tcp-keywords" => {
                    s.always_raw_tcp_keywords = v
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "force-http-engine-hosts" => {
                    s.force_http_engine_hosts = HostList::parse(v);
                }
                "block-quic" => {
                    if let Some(mode) = GlobalBlockQuicMode::parse(v) {
                        s.block_quic = mode;
                    } else {
                        warn!(value = %v, "unknown block-quic mode; using per-policy");
                    }
                }
                "udp-policy-not-supported-behaviour" => {
                    if let Some(behaviour) = UdpPolicyNotSupportedBehaviour::parse(v) {
                        s.udp_policy_not_supported_behaviour = behaviour;
                    } else {
                        warn!(
                            value = %v,
                            fallback = %UdpPolicyNotSupportedBehaviour::default(),
                            "unknown udp-policy-not-supported-behaviour; using safe default"
                        );
                    }
                }
                "udp-priority" => {
                    if let Some(enabled) = parse_bool(v) {
                        s.udp_priority = enabled;
                    }
                }
                "icmp-forwarding" => {
                    if let Some(enabled) = parse_bool(v) {
                        s.icmp_forwarding = enabled;
                    }
                }
                "proxy-test-udp" => match UdpProbeTarget::parse(v) {
                    Ok(target) => s.proxy_test_udp = Some(target),
                    Err(error) => warn!(
                        value = %v,
                        %error,
                        "invalid proxy-test-udp; UDP health checks are disabled"
                    ),
                },
                "geoip-maxmind-url" => {
                    s.geoip_maxmind_url = Some(v.to_string());
                    s.geoip_maxmind_module = entry.module().map(str::to_owned);
                }
                "asn-maxmind-url" => {
                    s.asn_maxmind_url = Some(v.to_string());
                    s.asn_maxmind_module = entry.module().map(str::to_owned);
                }
                "disable-geoip-db-auto-update" => {
                    if let Some(b) = parse_bool(v) {
                        s.disable_geoip_db_auto_update = b;
                    }
                }
                "always-real-ip" => {
                    s.always_real_ip = HostList::parse(v);
                }
                "dns-server" => {
                    s.dns_server = Some(v.to_string());
                }
                "dns-failed-server" => {
                    s.dns_failed_server = Some(v.to_string());
                }
                "encrypted-dns-server" | "doh-server" => {
                    s.encrypted_dns_server = Some(v.to_string());
                }
                "encrypted-dns-follow-outbound-mode" | "doh-follow-outbound-mode" => {
                    if let Some(b) = parse_bool(v) {
                        s.encrypted_dns_follow_outbound_mode = b;
                    }
                }
                "encrypted-dns-skip-cert-verification" | "doh-skip-cert-verification" => {
                    if let Some(b) = parse_bool(v) {
                        s.encrypted_dns_skip_cert_verify = b;
                    }
                }
                "allow-dns-svcb" => {
                    if let Some(b) = parse_bool(v) {
                        s.allow_dns_svcb = b;
                    }
                }
                "hijack-dns" => {
                    s.hijack_dns = Some(v.to_string());
                }
                "bypass-tun" => {
                    s.bypass_tun = Some(v.to_string());
                }
                "tun-excluded-routes" => {
                    s.tun_excluded_routes = Some(v.to_string());
                }
                "tun-included-routes" => {
                    s.tun_included_routes = Some(v.to_string());
                }
                "replica" => {
                    if let Some(b) = parse_bool(v) {
                        s.replica = b;
                    }
                }
                // Platform UI / OS-integration keys: accepted, no CLI behaviour yet.
                "bypass-system"
                | "proxy-settings-interface"
                | "show-primary-interface-changed-notification"
                | "network-framework"
                | "use-default-policy-if-wifi-not-primary"
                | "wifi-assist"
                | "all-networks"
                | "all-hybrid"
                | "allow-hotspot-access"
                | "compatibility-mode"
                | "auto-suspend"
                | "include-all-networks"
                | "include-local-networks"
                | "include-apns"
                | "include-cellular-services"
                | "hide-vpn-icon"
                | "subnet-exp-wifi-always-match"
                | "debug-cpu-usage"
                | "debug-memory-usage"
                | "ipv6-vif" => {
                    s.platform_noop_keys.push(key.to_ascii_lowercase());
                }
                _ => {}
            }
        }
        // If only internet-test-url is set, use it as proxy_test_url.
        if s.proxy_test_url.contains("gstatic")
            && let Some(ref u) = s.internet_test_url
        {
            s.proxy_test_url = u.clone();
        }
        s
    }

    /// Effective probe URL for group health checks.
    pub fn effective_proxy_test_url(&self) -> &str {
        &self.proxy_test_url
    }

    /// Log which deferred / platform-noop options were seen (startup).
    pub fn log_deferred(&self, tun_routes_active: bool) {
        if !self.platform_noop_keys.is_empty() {
            tracing::info!(
                keys = ?self.platform_noop_keys,
                "general: platform/UI keys accepted as no-op on CLI"
            );
        }
        let mut deferred = Vec::new();
        // dns-server / encrypted-dns / always-real-ip / hijack-dns / geoip are active
        if !tun_routes_active
            && (self.bypass_tun.is_some()
                || self.tun_excluded_routes.is_some()
                || self.tun_included_routes.is_some())
        {
            deferred.push("tun-routes");
        }
        if self.replica {
            deferred.push("replica");
        }
        if !deferred.is_empty() {
            tracing::info!(
                keys = ?deferred,
                "general: options parsed but deferred (need design or missing data-plane)"
            );
        }
    }

    pub fn is_reject_policy(name: &str) -> bool {
        crate::profile::is_builtin_reject_policy(name)
    }

    /// Whether an explicit proxy client is allowed under its LAN restriction.
    pub fn allow_client(&self, peer: std::net::SocketAddr) -> bool {
        if !self.proxy_restricted_to_lan {
            return true;
        }
        is_lan_or_loopback(peer.ip())
    }

    /// Wi-Fi share listeners are LAN-only even when the generic restriction
    /// flags are disabled. They bind wildcard addresses for reachability, not
    /// to create a public proxy on multi-homed hosts.
    pub fn allow_wifi_client(&self, peer: std::net::SocketAddr) -> bool {
        is_lan_or_loopback(peer.ip())
    }

    /// Surge always-raw-tcp (host list or keyword). Takes priority over force-http.
    pub fn is_always_raw_tcp(&self, host: &str, port: u16) -> bool {
        if self.always_raw_tcp_hosts.matches(host, port) {
            return true;
        }
        let h = host.to_ascii_lowercase();
        self.always_raw_tcp_keywords
            .iter()
            .any(|k| !k.is_empty() && h.contains(k))
    }

    /// Force HTTP engine for host (ignored when always-raw matches).
    pub fn is_force_http_engine(&self, host: &str, port: u16) -> bool {
        if self.is_always_raw_tcp(host, port) {
            return false;
        }
        self.force_http_engine_hosts.matches(host, port)
    }

    /// Whether absolute-form HTTP should preserve hop-by-hop headers.
    pub fn preserve_http_headers(&self, host: &str, port: u16) -> bool {
        self.full_header_mode || self.is_always_raw_tcp(host, port)
    }
}

fn is_lan_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_lan_or_loopback_v4(v4),
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().is_some_and(is_lan_or_loopback_v4)
                || v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 (is_unique_local needs MSRV 1.84; keep 1.75)
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
        }
    }
}

fn is_lan_or_loopback_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        // 169.254.0.0/16 (Ipv4Addr::is_link_local needs MSRV 1.84; keep 1.75)
        || (v4.octets()[0] == 169 && v4.octets()[1] == 254)
        // CGNAT 100.64.0.0/10
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
}

fn parse_skip_proxy_list(v: &str) -> Vec<SkipPattern> {
    v.split(',').filter_map(SkipPattern::parse).collect()
}

/// Shared helpers for duration/bool parsing used by later General options.
pub(crate) fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

pub(crate) fn parse_duration_secs(v: &str) -> Option<Duration> {
    let t = v.trim();
    if let Ok(secs) = t.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    // fractional seconds (e.g. test-timeout = 0.5)
    if let Ok(f) = t.parse::<f64>()
        && f >= 0.0
        && f.is_finite()
    {
        return Some(Duration::from_secs_f64(f));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::observability::events::{RuntimeEventLayer, RuntimeEventLog};
    use crate::runtime::outbound::{BlockQuicMode, Outbound};
    use crate::runtime::policy::LeafPolicy;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn asn_database_url_is_loaded_from_general_settings() {
        let profile = parse_str(
            "[General]\nasn-maxmind-url = https://example.test/asn.mmdb\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&profile);
        assert_eq!(
            settings.asn_maxmind_url.as_deref(),
            Some("https://example.test/asn.mmdb")
        );
        assert_eq!(settings.asn_maxmind_module, None);
    }

    #[test]
    fn database_url_origins_follow_the_winning_general_entries() {
        let mut profile = parse_str(
            "[General]\ngeoip-maxmind-url=https://main.example.test/country.mmdb\n\
             asn-maxmind-url=https://main.example.test/asn.mmdb\n\
             geoip-maxmind-url=https://module.example.test/country.mmdb\n\
             asn-maxmind-url=https://module.example.test/asn.mmdb\n",
            &Default::default(),
        )
        .unwrap();
        let entries = &mut profile.sections[0].entries;
        let main = entries[..2].to_vec();
        for (entry, owner) in entries[2..].iter_mut().zip(["Alpha", "Beta"]) {
            let Entry::KeyValue { module, .. } = entry else {
                unreachable!();
            };
            *module = Some(owner.into());
        }
        let settings = GeneralSettings::from_profile(&profile);
        assert_eq!(settings.geoip_maxmind_module.as_deref(), Some("Alpha"));
        assert_eq!(settings.asn_maxmind_module.as_deref(), Some("Beta"));
        assert_eq!(
            settings.geoip_maxmind_url.as_deref(),
            Some("https://module.example.test/country.mmdb")
        );
        assert_eq!(
            settings.asn_maxmind_url.as_deref(),
            Some("https://module.example.test/asn.mmdb")
        );

        profile.sections[0].entries.extend(main);
        let settings = GeneralSettings::from_profile(&profile);
        assert_eq!(settings.geoip_maxmind_module, None);
        assert_eq!(settings.asn_maxmind_module, None);
        assert_eq!(
            settings.geoip_maxmind_url.as_deref(),
            Some("https://main.example.test/country.mmdb")
        );
        assert_eq!(
            settings.asn_maxmind_url.as_deref(),
            Some("https://main.example.test/asn.mmdb")
        );
    }

    #[test]
    fn verbose_captures_debug_logs_from_workspace_crates_only() {
        assert_eq!(LogLevel::Verbose.env_filter(), "spike=debug,warn");
        let events = RuntimeEventLog::new(16);
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(
                LogLevel::Verbose.env_filter(),
            ))
            .with(RuntimeEventLayer::new(events.clone()));

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "spike_core::runtime", "core debug");
            tracing::debug!(target: "spike_transport::tcp", "transport debug");
            tracing::debug!(target: "tokio::net", "dependency debug");
        });

        let logs = events.logs(0, 16);
        assert_eq!(logs.entries.len(), 2);
        assert_eq!(logs.entries[0].message, "core debug");
        assert_eq!(logs.entries[1].message, "transport debug");
    }

    #[test]
    fn loglevel_from_profile() {
        let p = parse_str(
            "[General]\nloglevel = warning\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Warning);
        assert_eq!(g.loglevel.env_filter(), "warn");
    }

    #[test]
    fn loglevel_default() {
        let p = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Info);
    }

    #[test]
    fn legacy_doh_flags_feed_encrypted_dns_settings() {
        let profile = parse_str(
            "[General]\ndoh-follow-outbound-mode=true\ndoh-skip-cert-verification=true\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&profile);
        assert!(settings.encrypted_dns_follow_outbound_mode);
        assert!(settings.encrypted_dns_skip_cert_verify);
    }

    #[test]
    fn udp_probe_target_requires_hostname_and_ipv4() {
        assert_eq!(
            UdpProbeTarget::parse(" Probe.Example.Test.@203.0.113.53 ").unwrap(),
            UdpProbeTarget {
                hostname: "probe.example.test".into(),
                server: Ipv4Addr::new(203, 0, 113, 53),
            }
        );
        for invalid in [
            "probe.example.test",
            "@203.0.113.53",
            "probe.example.test@2001:db8::53",
            "bad host.example@203.0.113.53",
            "probe.example.test@203.0.113.53@203.0.113.54",
        ] {
            assert!(UdpProbeTarget::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn general_udp_probe_target_is_typed_and_invalid_values_disable_it() {
        let valid = parse_str(
            "[General]\nproxy-test-udp=probe.example.test@203.0.113.53\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            GeneralSettings::from_profile(&valid)
                .proxy_test_udp
                .unwrap()
                .server,
            Ipv4Addr::new(203, 0, 113, 53)
        );

        let invalid = parse_str(
            "[General]\nproxy-test-udp=probe.example.test@2001:db8::53\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            GeneralSettings::from_profile(&invalid)
                .proxy_test_udp
                .is_none()
        );
    }

    #[test]
    fn udp_priority_defaults_on_and_parses_boolean() {
        let default_profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(GeneralSettings::from_profile(&default_profile).udp_priority);

        let disabled_profile = parse_str(
            "[General]\nudp-priority=false\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&disabled_profile);
        assert!(!settings.udp_priority);
        assert!(
            !settings
                .platform_noop_keys
                .iter()
                .any(|key| key == "udp-priority")
        );
    }

    #[test]
    fn icmp_forwarding_defaults_on_and_parses_boolean() {
        let default_profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(GeneralSettings::from_profile(&default_profile).icmp_forwarding);

        let disabled_profile = parse_str(
            "[General]\nicmp-forwarding=false\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&disabled_profile);
        assert!(!settings.icmp_forwarding);
        assert!(
            !settings
                .platform_noop_keys
                .iter()
                .any(|key| key == "icmp-forwarding")
        );
    }

    #[test]
    fn allow_dns_svcb_is_false_by_default_and_parses_boolean() {
        let default_profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!GeneralSettings::from_profile(&default_profile).allow_dns_svcb);

        let enabled_profile = parse_str(
            "[General]\nallow-dns-svcb = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&enabled_profile);
        assert!(settings.allow_dns_svcb);
        assert!(
            !settings
                .platform_noop_keys
                .iter()
                .any(|key| key == "allow-dns-svcb")
        );
    }

    #[test]
    fn local_host_proxy_target_is_active_and_defaults_off() {
        let default_profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!GeneralSettings::from_profile(&default_profile).use_local_host_item_for_proxy);

        let enabled_profile = parse_str(
            "[General]\nuse-local-host-item-for-proxy = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&enabled_profile);
        assert!(settings.use_local_host_item_for_proxy);
        assert!(
            !settings
                .platform_noop_keys
                .iter()
                .any(|key| key == "use-local-host-item-for-proxy")
        );
    }

    #[test]
    fn failed_dns_servers_are_active_when_configured() {
        let profile = parse_str(
            "[General]\ndns-failed-server = 192.0.2.53, tcp://dns.example.test:5353\n\
             [Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&profile);
        assert_eq!(
            settings.dns_failed_server.as_deref(),
            Some("192.0.2.53, tcp://dns.example.test:5353")
        );
        assert!(
            !settings
                .platform_noop_keys
                .iter()
                .any(|key| key == "dns-failed-server")
        );
    }

    #[test]
    fn system_socks_proxy_defaults_on_and_parses() {
        for (setting, expected) in [("", true), ("true", true), ("false", false)] {
            let entry = if setting.is_empty() {
                String::new()
            } else {
                format!("set-system-socks-proxy={setting}\n")
            };
            let profile = parse_str(
                &format!("[General]\n{entry}socks5-listen=127.0.0.1:2083\n[Rule]\nFINAL,DIRECT\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let settings = GeneralSettings::from_profile(&profile);
            assert_eq!(settings.set_system_socks_proxy, expected);
        }
    }

    #[test]
    fn current_platform_settings_are_recorded_as_noops() {
        let profile = parse_str(
            "[General]\nallow-hotspot-access=true\nall-hybrid=true\nset-system-socks-proxy=false\nsubnet-exp-wifi-always-match=true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let settings = GeneralSettings::from_profile(&profile);
        for key in [
            "allow-hotspot-access",
            "all-hybrid",
            "set-system-socks-proxy",
            "subnet-exp-wifi-always-match",
        ] {
            assert!(
                settings.platform_noop_keys.iter().any(|item| item == key),
                "missing no-op marker for {key}"
            );
        }
    }

    #[test]
    fn unsupported_udp_defaults_to_reject_and_parses_case_insensitively() {
        let default_profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            GeneralSettings::from_profile(&default_profile).udp_policy_not_supported_behaviour,
            UdpPolicyNotSupportedBehaviour::Reject
        );

        let direct_profile = parse_str(
            "[General]\nudp-policy-not-supported-behaviour = DiReCt\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            GeneralSettings::from_profile(&direct_profile).udp_policy_not_supported_behaviour,
            UdpPolicyNotSupportedBehaviour::Direct
        );
    }

    #[test]
    fn quic_blocking_obeys_global_and_policy_modes() {
        let mut direct = LeafPolicy::from(Outbound::Direct);
        let mut proxy = LeafPolicy::from(Outbound::Http {
            server: "proxy.example.test".into(),
            port: 8080,
            username: None,
            password: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: Vec::new(),
            client_identity: None,
            server_cert_verify_name: None,
            always_use_connect: false,
            headers: None,
        });

        let mut relay = LeafPolicy::from(Outbound::Socks5 {
            server: "relay.example.test".into(),
            port: 1080,
            username: None,
            password: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: Vec::new(),
            client_identity: None,
            server_cert_verify_name: None,
            udp_relay: true,
        });

        let per_policy = GlobalBlockQuicMode::PerPolicy;
        assert_eq!(per_policy.action(&direct), QuicAction::Allow);
        assert_eq!(per_policy.action(&proxy), QuicAction::Block);
        assert_eq!(per_policy.action(&relay), QuicAction::Adaptive);
        assert_eq!(
            GlobalBlockQuicMode::AllProxy.action(&proxy),
            QuicAction::Block
        );
        assert_eq!(
            GlobalBlockQuicMode::AllProxy.action(&direct),
            QuicAction::Allow
        );
        assert_eq!(GlobalBlockQuicMode::All.action(&direct), QuicAction::Block);
        assert_eq!(
            GlobalBlockQuicMode::AlwaysAllow.action(&proxy),
            QuicAction::Allow
        );

        let settings = GeneralSettings {
            block_quic: GlobalBlockQuicMode::All,
            ..GeneralSettings::default()
        };
        assert_eq!(
            settings.transparent_udp_quic_action("QUIC", &direct),
            QuicAction::Block
        );
        for protocol in ["UDP", "STUN"] {
            assert_eq!(
                settings.transparent_udp_quic_action(protocol, &direct),
                QuicAction::Allow
            );
        }

        proxy.block_quic = BlockQuicMode::Off;
        assert_eq!(per_policy.action(&proxy), QuicAction::Allow);
        direct.block_quic = BlockQuicMode::On;
        assert_eq!(per_policy.action(&direct), QuicAction::Block);
        direct.block_quic = BlockQuicMode::Adaptive;
        assert_eq!(per_policy.action(&direct), QuicAction::Adaptive);
        relay.block_quic = BlockQuicMode::parse(" Adaptive ").unwrap();
        assert_eq!(per_policy.action(&relay), QuicAction::Adaptive);
    }

    #[test]
    fn global_quic_mode_parser_is_case_insensitive() {
        let profile = parse_str(
            "[General]\nblock-quic = AlL-PrOxY\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            GeneralSettings::from_profile(&profile).block_quic,
            GlobalBlockQuicMode::AllProxy
        );
    }

    #[test]
    fn skip_proxy_patterns_are_parsed_for_direct_bypass() {
        let p = parse_str(
            "[General]\nskip-proxy = 127.0.0.1, 192.168.0.0/16, localhost, *.local, *.cn\n[Rule]\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert!(g.skip_proxy_enabled);
        assert_eq!(g.skip_proxy.len(), 5);
        assert!(g.skip_proxy[0].matches("127.0.0.1"));
        assert!(g.skip_proxy[1].matches("192.168.1.20"));
        assert!(g.skip_proxy[2].matches("localhost"));
        assert!(g.skip_proxy[3].matches("printer.local"));
        assert!(g.skip_proxy[4].matches("www.baidu.cn"));
        assert!(!g.skip_proxy.iter().any(|item| item.matches("example.com")));
    }

    #[test]
    fn exclude_simple_hostnames() {
        let p = parse_str(
            "[General]\nexclude-simple-hostnames = true\n[Rule]\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert!(g.exclude_simple_hostnames);
    }

    #[test]
    fn http_api_and_controller() {
        let p = parse_str(
            r#"[General]
http-api = mysurge@0.0.0.0:6159
external-controller-access = pwd@0.0.0.0:6158
[Rule]
FINAL,DIRECT
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        let api = g.http_api.as_ref().unwrap();
        assert_eq!(api.password.as_deref(), Some("mysurge"));
        assert_eq!(api.host, "0.0.0.0");
        assert_eq!(api.port, 6159);
        // http-api preferred
        assert_eq!(g.controller().unwrap().port, 6159);
    }

    #[test]
    fn controller_parse_variants() {
        let a = ControllerAccess::parse("secret@127.0.0.1:9090").unwrap();
        assert_eq!(a.password.as_deref(), Some("secret"));
        assert_eq!(a.port, 9090);
        let b = ControllerAccess::parse("8080").unwrap();
        assert_eq!(b.password, None);
        assert_eq!(b.port, 8080);
        assert_eq!(b.host, "127.0.0.1");
        let c = ControllerAccess::parse("@127.0.0.1:6170").unwrap();
        assert_eq!(c.password, None);
        assert_eq!(c.port, 6170);
    }

    #[test]
    fn always_raw_tcp_host_list() {
        let p = parse_str(
            "[General]\nalways-raw-tcp-hosts = example.com:443, *.game.local, -skip.game.local\nalways-raw-tcp-keywords = netflix\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert!(g.is_always_raw_tcp("example.com", 443));
        assert!(!g.is_always_raw_tcp("example.com", 80));
        assert!(g.is_always_raw_tcp("foo.game.local", 443));
        assert!(!g.is_always_raw_tcp("skip.game.local", 443));
        assert!(g.is_always_raw_tcp("api.netflix.com", 443));
        assert!(g.preserve_http_headers("example.com", 443));
    }

    #[test]
    fn host_list_special_tokens_match_address_families() {
        let list = HostList::parse(
            "<ipv4-address>, <ipv6-address>:0, <simple-hostname>, -<ip-address>:80",
        );
        assert!(list.matches("203.0.113.10", 443));
        assert!(!list.matches("203.0.113.10", 80));
        assert!(list.matches("2001:db8::1", 8443));
        assert!(list.matches("localhost", 80));
        assert!(!list.matches("app.example.test", 80));
        assert!(!list.matches("::1", 80));
    }

    #[test]
    fn probe_urls_and_fractional_timeout() {
        let p = parse_str(
            "[General]\nproxy-test-url = http://probe.example.test/204\ntest-timeout = 0.5\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.proxy_test_url, "http://probe.example.test/204");
        assert_eq!(g.test_timeout, Duration::from_millis(500));
    }

    #[test]
    fn proxy_restricted_to_lan() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        let p = parse_str(
            "[General]\nproxy-restricted-to-lan = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert!(g.proxy_restricted_to_lan);
        let lan: SocketAddr = (Ipv4Addr::new(192, 168, 1, 2), 1234).into();
        let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 1234).into();
        let public: SocketAddr = (Ipv4Addr::new(8, 8, 8, 8), 1234).into();
        let ipv6_lan: SocketAddr = ("fd00::1".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let ipv6_link_local: SocketAddr = ("fe80::1".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let ipv6_loopback: SocketAddr = (Ipv6Addr::LOCALHOST, 1234).into();
        let ipv6_public: SocketAddr =
            ("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let mapped_loopback: SocketAddr =
            ("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let mapped_lan: SocketAddr =
            ("::ffff:192.168.1.1".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let mapped_cgnat: SocketAddr =
            ("::ffff:100.64.0.1".parse::<Ipv6Addr>().unwrap(), 1234).into();
        let mapped_public: SocketAddr =
            ("::ffff:8.8.8.8".parse::<Ipv6Addr>().unwrap(), 1234).into();
        assert!(g.allow_client(lan));
        assert!(g.allow_client(loopback));
        assert!(!g.allow_client(public));
        assert!(g.allow_client(ipv6_lan));
        assert!(g.allow_client(ipv6_link_local));
        assert!(g.allow_client(ipv6_loopback));
        assert!(!g.allow_client(ipv6_public));
        assert!(g.allow_client(mapped_loopback));
        assert!(g.allow_client(mapped_lan));
        assert!(g.allow_client(mapped_cgnat));
        assert!(!g.allow_client(mapped_public));
    }

    #[test]
    fn wifi_share_is_always_lan_only() {
        use std::net::{Ipv4Addr, SocketAddr};
        let g = GeneralSettings::default();
        let lan: SocketAddr = (Ipv4Addr::new(192, 168, 1, 2), 1234).into();
        let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 1234).into();
        let public: SocketAddr = (Ipv4Addr::new(8, 8, 8, 8), 1234).into();
        assert!(g.allow_wifi_client(lan));
        assert!(g.allow_wifi_client(loopback));
        assert!(!g.allow_wifi_client(public));
    }
}
