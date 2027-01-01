use super::*;
use crate::runtime::domain_pattern::{DomainIndex, DomainKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DnsHijackRule {
    Any { port: u16 },
    Exact(SocketAddr),
}

impl DnsHijackRule {
    pub(super) fn matches(self, destination: SocketAddr) -> bool {
        match self {
            Self::Any { port } => destination.port() == port,
            Self::Exact(address) => address == destination,
        }
    }
}

pub(super) struct HijackConfig {
    pub(super) binds: Vec<SocketAddr>,
    pub(super) rules: Vec<DnsHijackRule>,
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

impl EncryptedUpstream {
    pub(super) fn display_target(&self) -> String {
        match self {
            Self::Tcp { host, port } => format!("tcp://{host}:{port}"),
            Self::Doh { url } | Self::Doh3 { url } => url.clone(),
            Self::Dot { addr, sni } => format!("tls://{addr}#{sni}"),
            Self::Doq { host, port } => format!("quic://{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub(crate) network_context: Option<Arc<crate::profile::SubnetNetwork>>,
    pub tfo_override: Option<bool>,
    /// Set only on an isolated CLI diagnostic resolver.
    pub(crate) diagnostic_interface: Option<spike_transport::InterfaceBinding>,
    /// Resolver state captured before the helper redirects the host's DNS.
    /// Reused, not rediscovered, by every profile reload in this runtime.
    pub(crate) capture_dns: Option<Arc<super::capture::CaptureDnsContext>>,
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
    pub(crate) host_mappings: Arc<HostMappings>,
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
            diagnostic_interface: None,
            network_context: None,
            tfo_override: None,
            servers: Vec::new(),
            failed_servers: Vec::new(),
            encrypted: Vec::new(),
            encrypted_configured: false,
            use_system_resolvers: true,
            capture_dns: None,
            skip_cert_verify: false,
            allow_svcb: false,
            follow_outbound: false,
            read_etc_hosts: true,
            ipv6: false,
            static_hosts: HashMap::new(),
            domain_servers: HashMap::new(),
            host_mappings: Arc::default(),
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
            diagnostic_interface: None,
            network_context: None,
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
            capture_dns: None,
            tfo_override: None,
            static_hosts: host.static_hosts,
            domain_servers: host.domain_servers,
            host_mappings: HostMappings::compile(host.mappings),
            hijack_binds: hijack.binds,
            hijack_rules: hijack.rules,
            fake_ip_enabled,
            reject_tracker: Arc::clone(&general.reject_tracker),
        }
    }

    pub(crate) fn from_general_with_network(
        profile: &Profile,
        general: &GeneralSettings,
        overrides: Option<&crate::profile::SsidSettingOverrides>,
    ) -> Result<Self> {
        let Some(overrides) = overrides else {
            return Ok(Self::from_general(profile, general));
        };
        let mut effective = general.clone();
        if let Some(servers) = &overrides.dns_servers {
            effective.dns_server = Some(servers.join(","));
        }
        if overrides.encrypted_dns_servers.is_some() {
            effective.encrypted_dns_server = None;
        }
        let mut config = Self::from_general(profile, &effective);
        config.tfo_override = crate::runtime::ssid_setting::tfo_override(overrides.tfo_behaviour);
        if let Some(servers) = &overrides.encrypted_dns_servers {
            let upstreams = parse_encrypted_endpoints(servers.iter().map(String::as_str));
            anyhow::ensure!(
                upstreams.len() == servers.len(),
                "Invalid per-network encrypted DNS endpoint"
            );
            config.encrypted.extend(upstreams);
            config.encrypted_configured |= !servers.is_empty();
        }
        Ok(config)
    }

    pub(crate) fn with_host_set_mappings(
        self,
        profile: &Profile,
        base_dir: std::path::PathBuf,
        remote_texts: &HashMap<String, String>,
        geosite: &HashMap<String, GeoSiteDatabase>,
    ) -> Result<Self> {
        self.with_host_sets(profile, || ExpandOptions {
            geosite: geosite.clone(),
            ..host_set_options(base_dir, remote_texts)
        })
    }

    pub(crate) fn with_loaded_host_set_mappings(
        self,
        profile: &Profile,
        base_dir: std::path::PathBuf,
        remote_texts: &HashMap<String, String>,
        local_texts: &HashMap<std::path::PathBuf, std::sync::Arc<str>>,
        geosite: &HashMap<String, GeoSiteDatabase>,
    ) -> Result<Self> {
        self.with_host_sets(profile, || ExpandOptions {
            base_dir,
            remote_texts: remote_texts.clone(),
            local_texts: local_texts
                .iter()
                .map(|(path, text)| (path.clone(), text.to_string()))
                .collect(),
            local_texts_only: true,
            geosite: geosite.clone(),
            ..Default::default()
        })
    }

    fn with_host_sets(
        mut self,
        profile: &Profile,
        options: impl FnOnce() -> ExpandOptions,
    ) -> Result<Self> {
        let bindings = collect_host_set_bindings(profile);
        // from_general already compiled the direct mappings for this profile.
        // Avoid copying rule resources and rebuilding that index on every reload.
        if !bindings.is_empty() {
            self.host_mappings = HostMappings::compile(expand_host_set_mappings_inner(
                profile,
                bindings,
                options(),
            )?);
        }
        Ok(self)
    }

    pub(crate) fn validate_script_references(
        &self,
        mut has_dns_script: impl FnMut(&str) -> bool,
    ) -> Result<()> {
        for (index, mapping) in self.host_mappings.iter().enumerate() {
            if let HostMappingAction::Script(name) = &mapping.action {
                anyhow::ensure!(
                    has_dns_script(name),
                    "host mapping {} references an unavailable DNS script",
                    index + 1
                );
            }
        }
        Ok(())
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

    /// Reject known self endpoints, not the user's choice of `system`.
    /// Names are checked again after protected bootstrap resolves them.
    pub(crate) fn validate_capture_dns_endpoints(&self) -> Result<()> {
        fn address(value: IpAddr) -> Result<()> {
            if !super::system_snapshot::safe_upstream(value) {
                bail!("a DNS upstream points into Spike's virtual network or an invalid address");
            }
            Ok(())
        }
        fn literal(host: &str) -> Result<()> {
            if let Ok(ip) = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
            {
                address(ip)?;
            }
            Ok(())
        }
        fn encrypted(upstream: &EncryptedUpstream) -> Result<()> {
            match upstream {
                EncryptedUpstream::Tcp { host, .. } | EncryptedUpstream::Doq { host, .. } => {
                    literal(host)
                }
                EncryptedUpstream::Doh { url } | EncryptedUpstream::Doh3 { url } => {
                    let parsed = reqwest::Url::parse(url)?;
                    literal(parsed.host_str().context("DNS endpoint has no host")?)
                }
                EncryptedUpstream::Dot { addr, sni } => {
                    if addr.ip().is_unspecified() {
                        literal(sni)
                    } else {
                        address(addr.ip())
                    }
                }
            }
        }
        for server in self
            .servers
            .iter()
            .chain(self.domain_servers.values().flatten())
        {
            address(server.ip())?;
        }
        for server in &self.failed_servers {
            match server {
                DnsFallbackUpstream::Udp(server) => address(server.ip())?,
                DnsFallbackUpstream::Tcp { host, .. } => literal(host)?,
            }
        }
        for upstream in &self.encrypted {
            encrypted(upstream)?;
        }
        for mapping in self.host_mappings.iter() {
            if let Some(resolvers) = mapping.action.resolvers() {
                for resolver in resolvers {
                    match resolver {
                        HostResolverEndpoint::Plain(server) => address(server.ip())?,
                        HostResolverEndpoint::Encrypted(upstream) => encrypted(upstream)?,
                        HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Backward-compatible helper used by unit tests.
    #[cfg(any(test, feature = "test-support"))]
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

pub(super) fn encrypted_dns_is_explicitly_enabled(raw: &str) -> bool {
    let raw = raw.trim();
    !raw.is_empty() && !raw.eq_ignore_ascii_case("off")
}

pub(super) fn parse_dns_server_list(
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

pub(super) fn redact_dns_endpoint(endpoint: &str) -> String {
    crate::runtime::url_pattern::redact_remote_url(endpoint)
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
    let Some(raw) = raw else {
        return Vec::new();
    };
    parse_encrypted_endpoints(raw.split(','))
}

fn parse_encrypted_endpoints<'a>(
    endpoints: impl IntoIterator<Item = &'a str>,
) -> Vec<EncryptedUpstream> {
    let mut out = Vec::new();
    for part in endpoints {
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

pub(super) fn parse_hijack_config(raw: Option<&str>) -> HijackConfig {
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
    pub(super) pattern: String,
    pub(super) matcher: DomainWildcardPattern,
    pub(super) action: HostMappingAction,
    pub(super) resolver_parent_suffix: bool,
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
pub(super) enum HostMappingAction {
    Addresses(Vec<IpAddr>),
    /// A domain target, resolved once by `resolvers` when the item is written
    /// as `target, server:...`, otherwise by the global upstreams.
    Alias {
        target: String,
        resolvers: Option<Vec<HostResolverEndpoint>>,
    },
    Resolvers(Vec<HostResolverEndpoint>),
    Script(String),
    Invalid,
}

impl HostMappingAction {
    fn supports_set_binding(&self) -> bool {
        matches!(
            self,
            Self::Addresses(_) | Self::Alias { .. } | Self::Resolvers(_)
        )
    }

    /// DNS servers named by the item, either as its action or as the
    /// resolvers of an alias target.
    pub(super) fn resolvers(&self) -> Option<&[HostResolverEndpoint]> {
        match self {
            Self::Resolvers(resolvers)
            | Self::Alias {
                resolvers: Some(resolvers),
                ..
            } => Some(resolvers),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HostResolverEndpoint {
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
            let action = parse_host_action(body);
            let literal = !host.contains(['*', '?', '[']);
            match &action {
                HostMappingAction::Resolvers(resolvers) if literal => {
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
                HostMappingAction::Addresses(ips) if literal => {
                    parsed.static_hosts.insert(host.clone(), ips.clone());
                }
                _ => {}
            }
            let parent_suffix = matches!(action, HostMappingAction::Resolvers(_));
            parsed
                .mappings
                .push(HostMapping::new(host, action, parent_suffix));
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
    // `target, server:...` names the servers for one target. Only the first
    // element may be the target; an address target is answered locally.
    let parts = body.split(',').collect::<Vec<_>>();
    if let Some(index) = parts.iter().skip(1).position(|part| {
        part.trim_start()
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("server:"))
    }) {
        let target = parts[0].trim();
        let endpoints = parts[index + 1..].join(",");
        let endpoints = endpoints.trim_start()[7..].trim();
        if index != 0 || target.is_empty() {
            return HostMappingAction::Invalid;
        }
        let Some(resolvers) = parse_host_resolvers(endpoints) else {
            return HostMappingAction::Invalid;
        };
        if let Ok(ip) = target.parse::<IpAddr>() {
            return HostMappingAction::Addresses(vec![ip]);
        }
        return host_alias_target(target).map_or(HostMappingAction::Invalid, |target| {
            HostMappingAction::Alias {
                target,
                resolvers: Some(resolvers),
            }
        });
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
    host_alias_target(body).map_or(HostMappingAction::Invalid, |target| {
        HostMappingAction::Alias {
            target,
            resolvers: None,
        }
    })
}

fn host_alias_target(body: &str) -> Option<String> {
    validate_query_name(body)
        .ok()
        .filter(|alias| alias.parse::<IpAddr>().is_err())
}

/// Inspect an editor-supplied mapping with the runtime grammar, without DNS I/O.
pub fn inspect_host_mapping(name: &str, value: &str) -> Result<&'static str> {
    let name = name.trim();
    let set_reference = host_set_reference(name);
    if let Some((_, reference)) = set_reference {
        if reference.is_empty() {
            bail!("Host set reference must not be empty");
        }
    } else if name.is_empty() || name.len() > 253 || name.chars().any(char::is_whitespace) {
        bail!("Host pattern must be a nonempty hostname or wildcard pattern");
    }
    let action = parse_host_action(value);
    if set_reference.is_some() && !action.supports_set_binding() {
        bail!("Host set bindings support only addresses, aliases or resolvers");
    }
    match action {
        HostMappingAction::Addresses(_) => Ok("addresses"),
        HostMappingAction::Alias { .. } => Ok("alias"),
        HostMappingAction::Resolvers(_) => Ok("resolvers"),
        HostMappingAction::Script(_) => Ok("script"),
        HostMappingAction::Invalid => bail!("invalid Host mapping value"),
    }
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

fn host_set_options(
    base_dir: std::path::PathBuf,
    remote_texts: &HashMap<String, String>,
) -> ExpandOptions {
    ExpandOptions {
        base_dir,
        expand_local: true,
        max_depth: 16,
        remote_texts: remote_texts.clone(),
        ..Default::default()
    }
}

#[cfg(test)]
pub(super) fn expand_host_set_mappings(
    profile: &Profile,
    base_dir: std::path::PathBuf,
    remote_texts: &HashMap<String, String>,
) -> Result<Vec<HostMapping>> {
    expand_host_set_mappings_inner(
        profile,
        collect_host_set_bindings(profile),
        host_set_options(base_dir, remote_texts),
    )
}

fn expand_host_set_mappings_inner(
    profile: &Profile,
    bindings: Vec<HostSetBinding>,
    options: ExpandOptions,
) -> Result<Vec<HostMapping>> {
    let mut expanded_bindings = Vec::new();
    for binding in bindings {
        if binding.reference.is_empty() || !binding.action.supports_set_binding() {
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
        let safe_reference = if crate::runtime::url_pattern::looks_like_url(&binding.reference) {
            crate::runtime::url_pattern::redact_remote_url(&binding.reference)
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
            .any(|reference| !options.remote_texts.contains_key(reference))
        {
            bail!("[Host] {} remote source is unavailable", binding.set_type);
        }
        if report
            .geosite_sources
            .iter()
            .any(|source| !options.geosite.contains_key(source))
        {
            bail!(
                "[Host] {} GEOSITE database is unavailable",
                binding.set_type
            );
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

pub(super) fn parse_host_resolvers(raw: &str) -> Option<Vec<HostResolverEndpoint>> {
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

/// The ordered entries and their indexes travel together across resolver forks.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HostMappings {
    entries: Box<[HostMapping]>,
    domains: DomainIndex,
    globs: Vec<usize>,
    parent_resolvers: HashMap<String, usize>,
}

impl std::ops::Deref for HostMappings {
    type Target = [HostMapping];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl HostMappings {
    fn compile(entries: Vec<HostMapping>) -> Arc<Self> {
        let mut domains = DomainIndex::default();
        let mut globs = Vec::new();
        let mut parent_resolvers = HashMap::new();
        for (index, mapping) in entries.iter().enumerate() {
            let Some(key) = mapping.matcher.key() else {
                globs.push(index);
                continue;
            };
            if matches!(key, DomainKey::Exact(_))
                && mapping.resolver_parent_suffix
                && matches!(mapping.action, HostMappingAction::Resolvers(_))
            {
                parent_resolvers
                    .entry(mapping.pattern.clone())
                    .or_insert(index);
            }
            domains.insert(key, index);
        }
        domains.shrink_to_fit();
        Arc::new(Self {
            entries: entries.into_boxed_slice(),
            domains,
            globs,
            parent_resolvers,
        })
    }

    pub(super) fn lookup(&self, host: &str) -> Option<&HostMapping> {
        let indexed = self.domains.first_match(host);
        for &index in &self.globs {
            if indexed.is_some_and(|first| index >= first) {
                break;
            }
            if self.entries[index].matcher.is_match(host) {
                return Some(&self.entries[index]);
            }
        }
        if let Some(index) = indexed {
            return Some(&self.entries[index]);
        }
        // Only explicit server: items inherit to children, and only after
        // every direct match has missed. The longest parent takes precedence.
        if self.parent_resolvers.is_empty() {
            return None;
        }
        let (_, parent) = host.split_once('.')?;
        longest_domain_suffix(&self.parent_resolvers, parent).map(|&index| &self.entries[index])
    }
}

#[cfg(test)]
mod host_index_tests {
    use super::*;

    #[test]
    fn plain_host_mappings_reuse_the_index_without_loading_rule_resources() {
        let profile =
            crate::parse_str("[Host]\n*.example.test = 192.0.2.1\n", &Default::default()).unwrap();
        let config = DnsConfig::from_profile(&profile, false, false, None);
        let original = Arc::clone(&config.host_mappings);
        let config = config
            .with_host_sets(&profile, || panic!("no set bindings"))
            .unwrap();
        assert!(Arc::ptr_eq(&original, &config.host_mappings));
        assert!(config.host_mappings.lookup("app.example.test").is_some());
    }

    #[test]
    fn ordered_candidates_and_resolver_fallback_match_a_linear_scan() {
        let templates = [
            ("example.test", true),
            ("child.example.test", true),
            ("child.example.test", true),
            ("set.child.example.test", false),
            ("*.zone.example.test", false),
            ("api.zone.example.test", false),
            ("*.sub.zone.example.test", false),
            ("api-?.*.example.test", false),
            ("cdn[1-4].zone.example.test", false),
            ("*needle*", false),
        ];
        for start in 0..templates.len() {
            let entries = templates
                .iter()
                .cycle()
                .skip(start)
                .take(templates.len())
                .map(|&(pattern, parent)| {
                    HostMapping::new(
                        pattern.into(),
                        HostMappingAction::Resolvers(vec![HostResolverEndpoint::System]),
                        parent,
                    )
                })
                .collect();
            let mappings = HostMappings::compile(entries);
            assert_eq!(mappings.globs.len(), 3);
            for host in [
                "example.test",
                "child.example.test",
                "a.child.example.test",
                "b.set.child.example.test",
                "zone.example.test",
                "api.zone.example.test",
                "api-x.child.example.test",
                "api-x.sub.zone.example.test",
                "cdn2.zone.example.test",
                "needle.example.test",
                "x..zone.example.test",
                "other.test",
            ] {
                let expected = mappings
                    .iter()
                    .position(|m| m.matcher.is_match(host))
                    .or_else(|| {
                        mappings
                            .iter()
                            .enumerate()
                            .filter(|(_, m)| {
                                m.resolver_parent_suffix
                                    && host
                                        .strip_suffix(&m.pattern)
                                        .is_some_and(|prefix| prefix.ends_with('.'))
                            })
                            .max_by_key(|(i, m)| (m.pattern.len(), std::cmp::Reverse(*i)))
                            .map(|(i, _)| i)
                    });
                let actual = mappings
                    .lookup(host)
                    .map(|hit| mappings.iter().position(|m| std::ptr::eq(m, hit)).unwrap());
                assert_eq!(actual, expected, "rotation {start}, {host}");
            }
        }
    }
}

#[cfg(test)]
mod traditional_tun_system_resolver_tests {
    use super::*;

    #[test]
    fn default_and_host_system_resolvers_are_valid_capture_inputs() {
        DnsConfig::default()
            .validate_capture_dns_endpoints()
            .unwrap();
        for token in ["system", "syslib", "force-syslib"] {
            let config = DnsConfig {
                host_mappings: HostMappings::compile(vec![HostMapping::new(
                    "internal.example".into(),
                    HostMappingAction::Resolvers(parse_host_resolvers(token).unwrap()),
                    true,
                )]),
                ..Default::default()
            };
            config.validate_capture_dns_endpoints().unwrap();
        }
    }

    #[test]
    fn self_referential_plain_encrypted_and_host_endpoints_are_rejected() {
        for endpoint in [
            "198.18.0.2",
            "tls://198.18.0.2",
            "https://198.18.0.2/dns-query",
        ] {
            let config = DnsConfig {
                host_mappings: HostMappings::compile(vec![HostMapping::new(
                    "internal.example".into(),
                    HostMappingAction::Resolvers(parse_host_resolvers(endpoint).unwrap()),
                    true,
                )]),
                ..Default::default()
            };
            assert!(config.validate_capture_dns_endpoints().is_err());
        }
    }
}
