//! Application-scoped Tailscale policy backed by the official userspace daemon.
//!
//! Spike owns a private `tailscaled --tun=userspace-networking` instance for
//! each policy configuration and sends TCP/UDP through its loopback SOCKS5
//! listener. This keeps the policy out of the host routing table while using
//! Tailscale's official control, WireGuard, DERP, route and MagicDNS stacks.

use super::child_lifecycle::{ChildExitCleanup, ManagedChild, ManagedCommandExt};
use crate::profile::{Entry, Profile};
use crate::runtime::RuntimeDirectories;
use crate::runtime::directories::ensure_private_directory;
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use spike_transport::AnyStream;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub(crate) mod auth_warning;
pub(crate) mod authorization;
mod daemon;
mod daemon_output;
mod dns_reachability;
pub(crate) mod identity;
mod orphan;
pub(crate) mod publication;
mod registration;
pub(in crate::runtime) mod registry;
mod session;
pub(crate) mod staging;
mod status;
#[cfg(test)]
mod tests;

const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const DEFAULT_MTU: u16 = 1280;
const MIN_MTU: u16 = 576;
const MAX_MTU: u16 = 1420;
const MAX_POOLED_SESSIONS: usize = 64;
const INITIALIZATION_ALLOWANCE: Duration = Duration::from_secs(10);
const DAEMON_POLL_INTERVAL: Duration = Duration::from_millis(100);
const EXIT_NODE_POLL_INTERVAL: Duration = Duration::from_millis(100);
const POLICY_PROXY_HEADER_LIMIT: usize = 16 * 1024;
const POLICY_PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const POLICY_PROXY_MAX_CONNECTIONS: usize = 64;
const POLICY_PROXY_COPY_BUFFER: usize = 64 * 1024;
const DYNAMIC_ROUTE_POLL_INTERVAL: Duration = Duration::from_secs(15);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const MAX_STATUS_ADDRESSES: usize = 16;
const MAX_STATUS_PEERS: usize = 256;
const MAX_SPLIT_DNS_ROUTES: usize = 128;
const MAX_SPLIT_DNS_RESOLVERS: usize = 8;
const RUNTIME_STATUS_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_RUNTIME_STATUS_CACHE_ENTRIES: usize = 256;

pub(crate) type UnderlyingDial = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<AnyStream>> + Send + 'static>>
        + Send
        + Sync,
>;

/// Policy chains that carry a session's DERP and control connections.
#[derive(Clone, Default)]
pub(crate) struct PolicyTransportDials {
    pub(crate) derp: Option<UnderlyingDial>,
    pub(crate) control: Option<UnderlyingDial>,
}

/// Identifies a pooled session and how a new one reaches the tailnet.
#[derive(Clone)]
pub(crate) struct SessionRequest {
    pub(crate) scope: String,
    pub(crate) config: Arc<TailscaleConfig>,
    pub(crate) dial_options: super::DialOptions,
    pub(crate) transport: PolicyTransportDials,
    pub(crate) dynamic_route_sink: Option<DynamicRouteSink>,
    /// Resolver whose `[Host]` section applies to this session's lookups.
    pub(crate) host_resolver: Option<Arc<crate::runtime::dns::DnsResolver>>,
}

#[derive(Debug)]
pub(crate) struct DynamicRouteSink {
    router: Mutex<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
    policy: String,
    owner: u64,
    /// Routes last published, so a new router can receive them at once.
    published: Mutex<Option<crate::runtime::network::DynamicPolicyRoutes>>,
}

impl Clone for DynamicRouteSink {
    fn clone(&self) -> Self {
        Self::new(self.current_router(), &self.policy)
    }
}

impl DynamicRouteSink {
    pub(crate) fn new(
        router: Weak<dyn crate::runtime::network::DynamicRouteTarget>,
        policy: &str,
    ) -> Self {
        Self {
            router: Mutex::new(router),
            policy: policy.to_string(),
            owner: rand::random(),
            published: Mutex::new(None),
        }
    }

    fn current_router(&self) -> Weak<dyn crate::runtime::network::DynamicRouteTarget> {
        self.router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn replace(&self, routes: crate::runtime::network::DynamicPolicyRoutes) -> bool {
        let Some(router) = self.current_router().upgrade() else {
            return false;
        };
        *self
            .published
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(routes.clone());
        router.replace_dynamic_policy_routes(&self.policy, self.owner, routes);
        true
    }

    fn clear(&self) {
        if let Some(router) = self.current_router().upgrade() {
            router.clear_dynamic_policy_routes(&self.policy, self.owner);
        }
    }

    /// Publish to `router` from now on, starting with the routes already
    /// known. The previous router is being replaced and keeps its copy.
    fn retarget(&self, router: Weak<dyn crate::runtime::network::DynamicRouteTarget>) {
        *self
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = router;
        let published = self
            .published
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(routes) = published {
            self.replace(routes);
        }
    }
}

impl Drop for DynamicRouteSink {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Clone)]
pub struct TailscaleConfig {
    section_name: String,
    auth_key: Option<String>,
    interactive_login: bool,
    control_url: String,
    hostname: Option<String>,
    derp_only: bool,
    auto_add_magic_dns_rule: bool,
    /// Bare node names such as `nas` resolve and route like their MagicDNS
    /// names.
    magic_dns_short_name: bool,
    exit_node: ExitNodeSelector,
    idle_keepalive: Option<Duration>,
    prefer_ipv6: bool,
    dns_servers: Vec<SocketAddr>,
    mtu: u16,
    allow_peer_access: bool,
    advertise_exit_node: bool,
    advertise_routes: Vec<String>,
    pub identity_digest: [u8; 32],
    config_digest: [u8; 32],
    pub registered_identity: Option<Arc<registry::RegisteredIdentity>>,
    /// The policy line binds an interface: control and DERP connections use
    /// it, so peer traffic is relayed over DERP. The binding itself is part of
    /// the session's physical dial identity.
    pub(in crate::runtime) bound_interface: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExitNodeSelector {
    None,
    Auto,
    Explicit(String),
}

impl fmt::Debug for TailscaleConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TailscaleConfig")
            .field("section_name", &self.section_name)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .field("interactive_login", &self.interactive_login)
            .field(
                "control_url",
                &crate::runtime::url_pattern::redact_remote_url(&self.control_url),
            )
            .field("hostname", &self.hostname)
            .field("derp_only", &self.derp_only)
            .field("auto_add_magic_dns_rule", &self.auto_add_magic_dns_rule)
            .field("magic_dns_short_name", &self.magic_dns_short_name)
            .field("exit_node", &self.exit_node)
            .field("idle_keepalive", &self.idle_keepalive)
            .field("prefer_ipv6", &self.prefer_ipv6)
            .field("dns_servers", &self.dns_servers)
            .field("mtu", &self.mtu)
            .field("allow_peer_access", &self.allow_peer_access)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("advertise_routes", &self.advertise_routes)
            .finish()
    }
}

impl TailscaleConfig {
    pub fn history_fingerprint(&self) -> [u8; 32] {
        let Self {
            section_name,
            auth_key,
            interactive_login,
            control_url,
            hostname,
            derp_only,
            auto_add_magic_dns_rule,
            magic_dns_short_name: _,
            exit_node,
            idle_keepalive,
            prefer_ipv6,
            dns_servers,
            mtu,
            allow_peer_access,
            advertise_exit_node,
            advertise_routes,
            identity_digest: _,
            config_digest: _,
            registered_identity,
            bound_interface: _,
        } = self;
        let exit_node = match exit_node {
            ExitNodeSelector::None => serde_json::json!(["none"]),
            ExitNodeSelector::Auto => serde_json::json!(["auto"]),
            ExitNodeSelector::Explicit(value) => serde_json::json!(["explicit", value]),
        };
        let mut fields = serde_json::json!([
            section_name,
            auth_key,
            interactive_login,
            control_url,
            hostname,
            derp_only,
            auto_add_magic_dns_rule,
            exit_node,
            idle_keepalive,
            prefer_ipv6,
            dns_servers,
            mtu
        ]);
        // Peer access fields join the digest only when set, so histories of
        // sections without them keep their identity.
        if (*allow_peer_access || *advertise_exit_node || !advertise_routes.is_empty())
            && let Some(fields) = fields.as_array_mut()
        {
            fields.push(serde_json::json!([
                "peer-access-v1",
                allow_peer_access,
                advertise_exit_node,
                advertise_routes
            ]));
        }
        let legacy = super::history_digest(fields);
        match registered_identity {
            Some(identity) => super::history_digest(serde_json::json!([
                "registered-tailscale-v1",
                legacy,
                identity.binding()
            ])),
            None => legacy,
        }
    }

    pub(crate) fn auto_add_magic_dns_rule(&self) -> bool {
        self.auto_add_magic_dns_rule
    }

    /// Whether tailnet peers may open connections to this node. Advertising
    /// an exit node or subnet routes implies it.
    pub(crate) fn peer_access(&self) -> bool {
        self.allow_peer_access || self.advertise_exit_node || !self.advertise_routes.is_empty()
    }

    pub(crate) fn uses_native_probe(&self) -> bool {
        self.exit_node == ExitNodeSelector::None
    }

    /// Whether `address` is a tailnet address (100.64.0.0/10 or
    /// fd7a:115c:a1e0::/48), reachable without an exit node.
    pub(crate) fn routes_private_address(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => {
                let [first, second, ..] = address.octets();
                first == 100 && (second & 0xc0) == 64
            }
            IpAddr::V6(address) => {
                let segments = address.segments();
                segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
            }
        }
    }

    pub fn with_registered_identity(&self, owner: &Path, state_root: &Path) -> Result<Arc<Self>> {
        let mut config = self.clone();
        ensure!(
            config.registered_identity.is_none(),
            "Identity already bound"
        );
        if config.interactive_login
            && config.auth_key.is_none()
            && let Some(identity) =
                registry::resolve(owner, &config.section_name, &config.control_url, state_root)?
        {
            config.attach_registered_identity(Arc::new(identity))?;
        }
        Ok(Arc::new(config))
    }

    fn attach_registered_identity(
        &mut self,
        identity: Arc<registry::RegisteredIdentity>,
    ) -> Result<()> {
        ensure!(
            self.registered_identity.is_none() && self.interactive_login && self.auth_key.is_none(),
            "Registered identity configuration is not eligible"
        );
        let mut digest = Sha256::new();
        digest.update(b"spike-tailscale-registered-config-v1\0");
        digest.update(self.config_digest);
        digest.update(identity.binding());
        self.config_digest = digest.finalize().into();
        identity.track()?;
        self.registered_identity = Some(identity);
        Ok(())
    }

    pub fn state_directory(&self, directories: &RuntimeDirectories) -> Result<PathBuf> {
        if let Some(identity) = &self.registered_identity {
            return identity.state_directory(&directories.state_dir);
        }
        let path = directories
            .state_dir
            .join("tailscale")
            .join(hex_prefix(&self.identity_digest, 32));
        ensure_private_directory(&path)?;
        Ok(path)
    }
}

/// Compile one Surge `[Tailscale name]` section into a runtime configuration.
pub fn config_from_profile(profile: &Profile, section_name: &str) -> Result<Arc<TailscaleConfig>> {
    let section = profile
        .sections_named("Tailscale")
        .find(|section| section.arg.as_deref() == Some(section_name))
        .with_context(|| format!("missing [Tailscale {section_name}]"))?;

    let mut auth_key = None;
    let mut interactive_login = false;
    let mut control_url = DEFAULT_CONTROL_URL.to_string();
    let mut hostname = None;
    let mut derp_only = false;
    let mut auto_add_magic_dns_rule = true;
    let mut magic_dns_short_name = false;
    let mut exit_node = ExitNodeSelector::None;
    let mut idle_keepalive = None;
    let mut prefer_ipv6 = false;
    let mut dns_servers = Vec::new();
    let mut mtu = DEFAULT_MTU;
    let mut allow_peer_access = false;
    let mut advertise_exit_node = false;
    let mut advertise_routes = Vec::new();
    let mut seen = HashSet::new();

    for entry in &section.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        let mut normalized = key.to_ascii_lowercase();
        // `accept-incoming` is the earlier name of `allow-peer-access`.
        if normalized == "accept-incoming" {
            normalized = "allow-peer-access".to_string();
        }
        if !seen.insert(normalized.clone()) {
            bail!("duplicate [Tailscale {section_name}] key `{key}`");
        }
        match normalized.as_str() {
            "auth-key" => {
                let value = value.trim();
                ensure!(
                    !value.is_empty(),
                    "[Tailscale {section_name}] auth-key must not be empty"
                );
                auth_key = Some(value.to_string());
            }
            "interactive-login" => interactive_login = parse_bool(value, "interactive-login")?,
            "control-url" => control_url = validate_control_url(value)?,
            "hostname" => {
                let value = value.trim().to_ascii_lowercase();
                ensure!(
                    !value.is_empty(),
                    "[Tailscale {section_name}] hostname must not be empty"
                );
                hostname = Some(value);
            }
            "derp-only" => derp_only = parse_bool(value, "derp-only")?,
            "auto-add-magic-dns-rule" => {
                auto_add_magic_dns_rule = parse_bool(value, "auto-add-magic-dns-rule")?
            }
            "magic-dns-short-name" => {
                magic_dns_short_name = parse_bool(value, "magic-dns-short-name")?
            }
            "exit-node" => {
                let value = value.trim();
                exit_node = match value.to_ascii_lowercase().as_str() {
                    "" | "none" => ExitNodeSelector::None,
                    "auto" => ExitNodeSelector::Auto,
                    _ => ExitNodeSelector::Explicit(value.trim_end_matches('.').to_string()),
                };
            }
            "idle-keepalive" => idle_keepalive = parse_idle_keepalive(value)?,
            "prefer-ipv6" => prefer_ipv6 = parse_bool(value, "prefer-ipv6")?,
            "dns-server" => dns_servers = parse_dns_servers(value)?,
            "mtu" => {
                mtu = value
                    .trim()
                    .parse::<u16>()
                    .with_context(|| format!("invalid Tailscale mtu `{value}`"))?;
                ensure!(
                    (MIN_MTU..=MAX_MTU).contains(&mtu),
                    "Tailscale mtu must be between {MIN_MTU} and {MAX_MTU}, got {mtu}"
                );
            }
            "allow-peer-access" => allow_peer_access = parse_bool(value, "allow-peer-access")?,
            "advertise-exit-node" => {
                advertise_exit_node = parse_bool(value, "advertise-exit-node")?
            }
            "advertise-routes" => advertise_routes = parse_advertise_routes(value)?,
            // Validated for profiles shared with WireGuard-style peer access. The
            // official daemon here hands peer connections to local services
            // itself, so no port can bypass it.
            "peer-passthrough-ports" => {
                if crate::runtime::outbound::wireguard::PassthroughPorts::parse(value)?.is_some() {
                    tracing::warn!(
                        section = section_name,
                        "Tailscale peer-passthrough-ports has no effect with the userspace daemon"
                    );
                }
            }
            other => bail!("unsupported [Tailscale {section_name}] key `{other}`"),
        }
    }

    match (auth_key.is_some(), interactive_login) {
        (true, false) | (false, true) => {}
        (true, true) => bail!(
            "[Tailscale {section_name}] auth-key and interactive-login are mutually exclusive"
        ),
        (false, false) => {
            bail!("[Tailscale {section_name}] requires auth-key or interactive-login=true")
        }
    }

    let identity_digest = identity_digest(section_name, auth_key.as_deref());
    let mut config = TailscaleConfig {
        section_name: section_name.to_string(),
        auth_key,
        interactive_login,
        control_url,
        hostname,
        derp_only,
        auto_add_magic_dns_rule,
        magic_dns_short_name,
        exit_node,
        idle_keepalive,
        prefer_ipv6,
        dns_servers,
        mtu,
        allow_peer_access,
        advertise_exit_node,
        advertise_routes,
        identity_digest,
        registered_identity: None,
        config_digest: [0; 32],
        bound_interface: false,
    };
    config.config_digest = config_digest(&config);
    Ok(Arc::new(config))
}

fn parse_bool(value: &str, name: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => bail!("Tailscale {name} expects a Boolean, got `{value}`"),
    }
}

fn validate_control_url(value: &str) -> Result<String> {
    let value = value.trim().trim_end_matches('/');
    let uri = value
        .parse::<http::Uri>()
        .context("invalid Tailscale control-url")?;
    ensure!(
        matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some(),
        "Tailscale control-url must be an absolute HTTP(S) URL"
    );
    Ok(value.to_string())
}

fn parse_idle_keepalive(value: &str) -> Result<Option<Duration>> {
    let value = value.trim();
    if matches!(value, "0" | "-1") {
        return Ok(None);
    }
    let seconds = value
        .parse::<u64>()
        .with_context(|| format!("invalid Tailscale idle-keepalive `{value}`"))?;
    ensure!(
        seconds > 0,
        "Tailscale idle-keepalive must be positive, 0, or -1"
    );
    Ok(Some(Duration::from_secs(seconds)))
}

/// Whether a `dns-server` entry names the device's resolvers, which a tunnel
/// section does not use.
pub fn is_system_dns_server(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("system")
}

fn parse_dns_servers(value: &str) -> Result<Vec<SocketAddr>> {
    let mut servers = Vec::new();
    let mut ignored_system = false;
    for value in value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        // Profiles that list `system` still load; the entry is ignored.
        if is_system_dns_server(value) {
            tracing::warn!(
                "Tailscale dns-server ignores `system`; list DNS server addresses instead"
            );
            ignored_system = true;
            continue;
        }
        let address = if let Ok(address) = value.parse::<SocketAddr>() {
            address
        } else {
            SocketAddr::new(
                value
                    .parse::<IpAddr>()
                    .with_context(|| format!("invalid Tailscale dns-server `{value}`"))?,
                53,
            )
        };
        ensure!(
            address.port() != 0 && !address.ip().is_unspecified() && !address.ip().is_multicast(),
            "Tailscale dns-server `{value}` must be a unicast address with a nonzero port"
        );
        servers.push(address);
    }
    ensure!(
        !servers.is_empty() || ignored_system,
        "Tailscale dns-server must not be empty"
    );
    Ok(servers)
}

/// Queries a `dns-server` no tailnet route covers over the device's own
/// network, for both address families.
async fn query_direct_dns(server: SocketAddr, host: &str) -> Result<ParsedDnsResponse> {
    let answer = crate::runtime::dns::query_udp_with_pool(server, host, true, None, None)
        .await
        .with_context(|| format!("DNS query to {server} over the device's network"))?;
    Ok(ParsedDnsResponse {
        addresses: answer.ips,
        ttl: answer.ttl,
        truncated: false,
    })
}

/// Parse subnet routes to advertise. Each entry is a network prefix without
/// host bits; default routes belong to `advertise-exit-node`.
fn parse_advertise_routes(value: &str) -> Result<Vec<String>> {
    let mut routes = Vec::new();
    for value in value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let (address, prefix) = value.split_once('/').with_context(|| {
            format!("Tailscale advertise-routes entry `{value}` must be a CIDR")
        })?;
        let address = address
            .trim()
            .parse::<IpAddr>()
            .with_context(|| format!("invalid Tailscale advertise-routes entry `{value}`"))?;
        let prefix = prefix
            .trim()
            .parse::<u8>()
            .with_context(|| format!("invalid Tailscale advertise-routes entry `{value}`"))?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        ensure!(
            prefix <= bits,
            "invalid Tailscale advertise-routes entry `{value}`"
        );
        ensure!(
            prefix > 0,
            "Tailscale advertise-routes must not contain a default route; use advertise-exit-node"
        );
        let host_bits = match address {
            IpAddr::V4(address) => {
                u32::from(address) & u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0) != 0
            }
            IpAddr::V6(address) => {
                u128::from(address) & u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0) != 0
            }
        };
        ensure!(
            !host_bits,
            "Tailscale advertise-routes entry `{value}` has host bits set"
        );
        let route = format!("{address}/{prefix}");
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    ensure!(
        !routes.is_empty(),
        "Tailscale advertise-routes must not be empty"
    );
    Ok(routes)
}

fn identity_digest(section_name: &str, auth_key: Option<&str>) -> [u8; 32] {
    let mut digest = Sha256::new();
    match auth_key {
        Some(auth_key) => {
            digest.update(b"auth-key\0");
            digest.update(auth_key.as_bytes());
        }
        None => {
            digest.update(b"interactive-login\0");
            digest.update(section_name.as_bytes());
        }
    }
    digest.finalize().into()
}

/// Digest of the parsed section settings that shape a session.
fn config_digest(config: &TailscaleConfig) -> [u8; 32] {
    let TailscaleConfig {
        identity_digest,
        interactive_login,
        control_url,
        hostname,
        derp_only,
        auto_add_magic_dns_rule,
        magic_dns_short_name,
        exit_node,
        idle_keepalive,
        prefer_ipv6,
        dns_servers,
        mtu,
        allow_peer_access,
        advertise_exit_node,
        advertise_routes,
        ..
    } = config;
    let (interactive_login, derp_only, auto_add_magic_dns_rule, prefer_ipv6) = (
        *interactive_login,
        *derp_only,
        *auto_add_magic_dns_rule,
        *prefer_ipv6,
    );
    let (allow_peer_access, advertise_exit_node) = (*allow_peer_access, *advertise_exit_node);
    let mut digest = blake3::Hasher::new();
    digest.update(identity_digest);
    digest.update(&[interactive_login as u8, derp_only as u8]);
    digest.update(&[auto_add_magic_dns_rule as u8, prefer_ipv6 as u8]);
    digest.update(control_url.as_bytes());
    digest.update(&[0]);
    digest.update(hostname.as_deref().unwrap_or_default().as_bytes());
    digest.update(&[0]);
    match exit_node {
        ExitNodeSelector::None => {
            digest.update(b"exit:none");
        }
        ExitNodeSelector::Auto => {
            digest.update(b"exit:auto");
        }
        ExitNodeSelector::Explicit(selector) => {
            digest.update(b"exit:explicit\0");
            digest.update(selector.as_bytes());
        }
    }
    digest.update(
        &idle_keepalive
            .map_or(0, |duration| duration.as_secs())
            .to_le_bytes(),
    );
    digest.update(&mtu.to_le_bytes());
    for server in dns_servers {
        digest.update(server.to_string().as_bytes());
        digest.update(&[0]);
    }
    if allow_peer_access || advertise_exit_node || !advertise_routes.is_empty() {
        digest.update(b"peer-access\0");
        digest.update(&[allow_peer_access as u8, advertise_exit_node as u8]);
        for route in advertise_routes {
            digest.update(route.as_bytes());
            digest.update(&[0]);
        }
    }
    // Joins only when set, so sections without it keep their digest.
    if *magic_dns_short_name {
        digest.update(b"magic-dns-short-name\0");
    }
    *digest.finalize().as_bytes()
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    scope: String,
    config_digest: [u8; 32],
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    tailscaled: OsString,
    tailscale: OsString,
    ecn: super::EcnMode,
    physical_dial: super::PhysicalDialIdentity,
}

#[derive(Clone, Debug)]
struct Binaries {
    tailscaled: OsString,
    tailscale: OsString,
}

impl Binaries {
    fn resolve() -> Result<Self> {
        Ok(Self {
            tailscaled: resolve_binary("SPIKE_TAILSCALED", "tailscaled")?,
            tailscale: resolve_binary("SPIKE_TAILSCALE", "tailscale")?,
        })
    }
}

fn resolve_binary(variable: &str, fallback: &str) -> Result<OsString> {
    match std::env::var_os(variable) {
        Some(value) if value.is_empty() => bail!("{variable} must not be empty"),
        Some(value) => Ok(value),
        None => Ok(OsString::from(fallback)),
    }
}

use session::*;
pub(crate) use session::{
    SessionRebinding, adopt_session, clear_session_scopes, dial_reused, is_session_self_address,
    native_probe_reused, runtime_status, session_reused, shutdown_sessions,
};

#[derive(Debug)]
struct SessionActivity {
    last_used: Mutex<Instant>,
    active: AtomicUsize,
}

impl SessionActivity {
    fn new() -> Self {
        Self {
            last_used: Mutex::new(Instant::now()),
            active: AtomicUsize::new(0),
        }
    }

    fn touch(&self) {
        *self
            .last_used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .elapsed()
    }

    fn acquire_lease(self: &Arc<Self>) -> TailscaleSessionLease {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.touch();
        TailscaleSessionLease {
            activity: Arc::clone(self),
        }
    }

    fn release_lease(&self) {
        self.touch();
        self.active.fetch_sub(1, Ordering::AcqRel);
    }

    fn is_idle_for(&self, idle_keepalive: Duration) -> bool {
        self.active.load(Ordering::Acquire) == 0 && self.idle_for() >= idle_keepalive
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) > 0
    }
}

pub(crate) struct TailscaleSessionLease {
    activity: Arc<SessionActivity>,
}

impl Drop for TailscaleSessionLease {
    fn drop(&mut self) {
        self.activity.release_lease();
    }
}

pub(crate) struct TailscaleSession {
    socks_address: SocketAddr,
    child: Mutex<Option<ManagedChild>>,
    binaries: Binaries,
    runtime_socket: RuntimeSocket,
    activity: Arc<SessionActivity>,
    _policy_proxy: Option<PolicyHttpProxy>,
    _dynamic_route_sink: Option<Arc<DynamicRouteSink>>,
    magic_dns: Arc<RwLock<MagicDnsRecords>>,
    split_dns: Arc<RwLock<Vec<SplitDnsRoute>>>,
    dns_reachability: Arc<dns_reachability::DnsReachability>,
    custom_dns: Vec<SocketAddr>,
    prefer_ipv6: bool,
    dns_cache: Mutex<HashMap<String, DnsCacheEntry>>,
    host_resolver: arc_swap::ArcSwapOption<crate::runtime::dns::DnsResolver>,
}

/// A tailnet DNS route that sends one domain and its subdomains to
/// restricted nameservers instead of the global resolvers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SplitDnsRoute {
    /// Lowercase domain without a trailing dot.
    pub domain: String,
    /// Resolver addresses as delivered by the control plane.
    pub resolvers: Vec<String>,
}

impl SplitDnsRoute {
    fn matches(&self, host: &str) -> bool {
        host == self.domain
            || host
                .strip_suffix(self.domain.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    }

    /// Plain IP or IP:port resolvers, which are queried through the policy.
    fn socket_resolvers(&self) -> Vec<SocketAddr> {
        self.resolvers
            .iter()
            .filter_map(|resolver| parse_split_dns_resolver(resolver))
            .collect()
    }
}

fn parse_split_dns_resolver(value: &str) -> Option<SocketAddr> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() != 0).then_some(address);
    }
    value
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}

/// The most specific split DNS route for `host`, if any.
fn split_dns_route_for<'a>(routes: &'a [SplitDnsRoute], host: &str) -> Option<&'a SplitDnsRoute> {
    routes
        .iter()
        .filter(|route| route.matches(host))
        .max_by_key(|route| route.domain.len())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TailscaleRuntimeStatus {
    pub state: String,
    pub backend_state: Option<String>,
    pub control_host: String,
    pub configured_hostname: Option<String>,
    pub hostname: Option<String>,
    pub dns_name: Option<String>,
    pub addresses: Vec<String>,
    pub active_connections: usize,
    pub transport: String,
    pub exit_node_selector: String,
    pub selected_exit_node: Option<String>,
    pub home_derp: Option<String>,
    pub magic_dns_suffix: Option<String>,
    pub dns_servers: Vec<String>,
    pub split_dns_routes: Vec<SplitDnsRoute>,
    /// Split DNS nameservers no peer, subnet route or selected exit node
    /// reaches. A `dns-server` outside the tailnet is queried over the
    /// device's network instead, so it is not listed.
    pub unreachable_dns_servers: Vec<String>,
    pub health_issues: usize,
    pub peers: Vec<TailscalePeerStatus>,
    pub error: Option<String>,
    /// `rejected` or `expired` until the node registers again.
    pub auth_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TailscalePeerStatus {
    pub name: String,
    pub addresses: Vec<String>,
    pub online: bool,
    pub active: bool,
    pub path: String,
    pub endpoint: Option<String>,
    pub relay: Option<String>,
    pub last_handshake: Option<String>,
    pub exit_node_candidate: bool,
}

enum TailscaleProcessState {
    Idle,
    Running,
    Failed(String),
}

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MagicDnsRecords {
    hosts: HashMap<String, Vec<IpAddr>>,
    /// This node's own tailnet addresses.
    self_addresses: Vec<IpAddr>,
}

impl fmt::Debug for TailscaleSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TailscaleSession")
            .field("socks_address", &self.socks_address)
            .field("socket_path", &self.runtime_socket.path)
            .finish_non_exhaustive()
    }
}

impl TailscaleSession {
    async fn start(
        key: &PoolKey,
        config: &TailscaleConfig,
        binaries: &Binaries,
        directories: &RuntimeDirectories,
        dial_options: super::DialOptions,
        transport_dials: PolicyTransportDials,
        dynamic_route_sink: Option<DynamicRouteSink>,
    ) -> Result<Arc<Self>> {
        let timeout = dial_options.timeout;
        if dial_options.ecn.enables_layer3() {
            warn!(
                section = %config.section_name,
                "Tailscale userspace daemon does not expose ECN controls; falling back to disabled ECN"
            );
        }
        let socket_id = hex_prefix(&key.config_digest, 12);
        let mut daemon = daemon::StartedDaemon::start(
            config,
            binaries,
            directories,
            &socket_id,
            dial_options,
            transport_dials,
        )
        .await?;
        let socket_path = daemon.runtime_socket.path.clone();
        if let Err(error) = configure_daemon(
            binaries,
            config,
            &socket_path,
            &daemon.state_directory,
            timeout,
            |event| {
                // Runtime registration has no editor recipient for login progress.
                let _ = (event.auth_url, event.state);
                Ok(())
            },
        )
        .await
        {
            let _ = daemon.child.kill().await;
            let _ = daemon.child.wait().await;
            warn!(
                section = %config.section_name,
                error = %format!("{error:#}"),
                "Tailscale session configuration failed"
            );
            if let Some(problem) = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<registration::AuthKeyProblem>())
            {
                auth_warning::record(directories, config, *problem);
            }
            return Err(error);
        }
        auth_warning::clear(directories, config);
        let daemon::StartedDaemon {
            mut child,
            runtime_socket,
            policy_proxy,
            socks_address,
            ..
        } = daemon;
        ensure_daemon_alive(&mut child)?;
        tokio::time::timeout(timeout, TcpStream::connect(socks_address))
            .await
            .with_context(|| format!("Tailscale SOCKS5 listener {socks_address} timed out"))??;
        debug!(
            section = %config.section_name,
            control_url = %crate::runtime::url_pattern::redact_remote_url(&config.control_url),
            %socks_address,
            "Tailscale policy session ready"
        );
        let session = Arc::new(Self {
            socks_address,
            child: Mutex::new(Some(child)),
            binaries: binaries.clone(),
            runtime_socket,
            activity: Arc::new(SessionActivity::new()),
            _policy_proxy: policy_proxy,
            _dynamic_route_sink: dynamic_route_sink.map(Arc::new),
            magic_dns: Arc::new(RwLock::new(MagicDnsRecords::default())),
            split_dns: Arc::new(RwLock::new(Vec::new())),
            dns_reachability: Arc::new(dns_reachability::DnsReachability::new(
                config.dns_servers.clone(),
            )),
            custom_dns: config.dns_servers.clone(),
            prefer_ipv6: config.prefer_ipv6,
            dns_cache: Mutex::new(HashMap::new()),
            host_resolver: arc_swap::ArcSwapOption::empty(),
        });
        register_session_records(&session.magic_dns);
        refresh_dynamic_routes(
            binaries,
            &socket_path,
            StatusTargets {
                sink: session._dynamic_route_sink.as_deref(),
                magic_dns: &session.magic_dns,
                split_dns: &session.split_dns,
                dns_reachability: &session.dns_reachability,
                short_names: config.magic_dns_short_name,
            },
            timeout,
        )
        .await?;
        spawn_dynamic_route_monitor(
            binaries.clone(),
            socket_path,
            session._dynamic_route_sink.clone(),
            config.magic_dns_short_name,
            timeout,
            Arc::downgrade(&session),
        );
        // Peers may connect at any time, so peer access keeps the session up.
        if !config.peer_access() {
            session.spawn_idle_reaper(config.idle_keepalive);
        }
        Ok(session)
    }

    fn is_closed(&self) -> bool {
        let Ok(mut child) = self.child.lock() else {
            return true;
        };
        child
            .as_mut()
            .is_none_or(|child| !matches!(child.try_wait(), Ok(None)))
    }

    /// Touch activity atomically while holding the child lock so a reused
    /// session cannot be reaped before the caller acquires its lease.
    fn touch_if_alive(&self) -> bool {
        let Ok(mut child) = self.child.lock() else {
            return false;
        };
        let alive = child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        if alive {
            self.activity.touch();
        }
        alive
    }

    fn process_state(&self) -> TailscaleProcessState {
        let Ok(mut child) = self.child.lock() else {
            return TailscaleProcessState::Failed("Tailscale process state lock failed".into());
        };
        let Some(child) = child.as_mut() else {
            return TailscaleProcessState::Idle;
        };
        match child.try_wait() {
            Ok(None) => TailscaleProcessState::Running,
            Ok(Some(status)) => {
                TailscaleProcessState::Failed(format!("Tailscale daemon exited with {status}"))
            }
            Err(error) => {
                TailscaleProcessState::Failed(format!("inspect Tailscale daemon: {error}"))
            }
        }
    }

    pub(crate) fn socks_address(&self) -> SocketAddr {
        self.socks_address
    }

    fn has_active_leases(&self) -> bool {
        self.activity.is_active()
    }

    pub(crate) fn lease(self: &Arc<Self>) -> TailscaleSessionLease {
        // Serialize with idle teardown so a newly acquired lease cannot lose
        // the daemon between checking idleness and taking `self.child`.
        let _child = self
            .child
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.activity.acquire_lease()
    }

    fn try_reap_if_idle(&self, idle_keepalive: Duration) -> bool {
        if !self.activity.is_idle_for(idle_keepalive) {
            return false;
        }
        let Ok(mut child) = self.child.lock() else {
            return true;
        };
        if !self.activity.is_idle_for(idle_keepalive) {
            return false;
        }
        let taken = child.take();
        drop(child);
        drop(taken);
        if let Some(sink) = self._dynamic_route_sink.as_ref() {
            sink.clear();
        }
        debug!(
            idle_seconds = idle_keepalive.as_secs(),
            "stopped idle Tailscale policy session"
        );
        true
    }

    fn spawn_idle_reaper(self: &Arc<Self>, idle_keepalive: Option<Duration>) {
        let Some(idle_keepalive) = idle_keepalive else {
            return;
        };
        let session = Arc::downgrade(self);
        crate::runtime::dns::spawn_connector_task(async move {
            let interval = idle_keepalive.min(Duration::from_secs(1));
            loop {
                tokio::time::sleep(interval).await;
                let Some(session) = session.upgrade() else {
                    return;
                };
                if session.try_reap_if_idle(idle_keepalive) {
                    return;
                }
            }
        });
    }

    pub(crate) async fn connect(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<AnyStream> {
        let lease = self.lease();
        let deadline = tokio::time::Instant::now() + timeout;
        let connect = async {
            let resolved = self.resolve_target(target_host).await?;
            let hint = if resolved.is_empty() {
                self.daemon_resolution_hint(target_host)
            } else {
                ""
            };
            let candidates = if resolved.is_empty() {
                vec![strip_ip_brackets(target_host).to_string()]
            } else {
                resolved
            };
            let mut failures = Vec::new();
            // tailscaled answers every failed dial with a SOCKS5 failure reply, so a
            // reply means the daemon and tailnet work and the target did not answer.
            let mut daemon_answered_every_attempt = true;
            let candidate_count = candidates.len();
            for (index, candidate) in candidates.into_iter().enumerate() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let remaining_candidates =
                    u32::try_from(candidate_count - index).unwrap_or(u32::MAX);
                let budget = remaining / remaining_candidates;
                if budget.is_zero() {
                    failures.push(format!("{candidate}: connect budget exhausted"));
                    daemon_answered_every_attempt = false;
                    break;
                }
                let attempt = async {
                    let stream =
                        TcpStream::connect(self.socks_address)
                            .await
                            .with_context(|| {
                                format!("connect Tailscale SOCKS5 at {}", self.socks_address)
                            })?;
                    let mut stream = spike_transport::TcpTrafficContext::capture().meter(stream);
                    super::socks5_handshake(&mut stream, None, None).await?;
                    super::socks5_connect(&mut stream, &candidate, target_port).await?;
                    Ok::<_, anyhow::Error>(stream)
                };
                match tokio::time::timeout(budget, attempt).await {
                    Ok(Ok(stream)) => {
                        return Ok(AnyStream::new(OwnedTailscaleStream {
                            stream,
                            _session: Arc::clone(self),
                            _lease: lease,
                        }));
                    }
                    Ok(Err(error)) => {
                        daemon_answered_every_attempt &= error
                            .chain()
                            .any(|cause| cause.is::<super::Socks5Rejected>());
                        failures.push(format!("{candidate}: {error:#}"));
                    }
                    Err(_) => {
                        daemon_answered_every_attempt = false;
                        failures.push(format!("{candidate}: connect timed out after {budget:?}"));
                    }
                }
            }
            let message = format!(
                "Tailscale could not connect to any resolved address for {target_host}:{target_port}: {}{hint}",
                failures.join("; ")
            );
            if daemon_answered_every_attempt && !failures.is_empty() {
                return Err(super::target_dial_rejected("Tailscale TCP", message));
            }
            bail!("{message}")
        };
        tokio::time::timeout_at(deadline, connect)
            .await
            .with_context(|| format!("Tailscale dial to {target_host}:{target_port} timed out"))?
    }

    /// Names `dns-server` when the daemon resolved `host` because the
    /// section has none, so a failed dial may be a failed lookup.
    fn daemon_resolution_hint(&self, host: &str) -> &'static str {
        let host = strip_ip_brackets(host);
        let split_dns = self
            .split_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if host.parse::<IpAddr>().is_err()
            && self.custom_dns.is_empty()
            && split_dns_route_for(&split_dns, &host.trim_end_matches('.').to_ascii_lowercase())
                .is_none()
        {
            " (the policy has no dns-server, so the Tailscale daemon resolved the name; set dns-server in its section to use another DNS server)"
        } else {
            ""
        }
    }

    pub(crate) async fn resolve_target(&self, host: &str) -> Result<Vec<String>> {
        let trimmed = strip_ip_brackets(host);
        if trimmed.parse::<IpAddr>().is_ok() {
            return Ok(Vec::new());
        }
        let mut normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        // `[Host]` comes first. An alias is one hop: the target replaces the
        // name below without another `[Host]` match.
        let host_resolver = self.host_resolver.load_full();
        if let Some(resolver) = host_resolver {
            match resolver.resolve_host_item(&normalized).await {
                crate::runtime::dns::SessionHostItem::Unmapped => {}
                crate::runtime::dns::SessionHostItem::Invalid => {
                    bail!("[Host] item for `{normalized}` is invalid");
                }
                crate::runtime::dns::SessionHostItem::Addresses(addresses) => {
                    return Ok(order_addresses(addresses, self.prefer_ipv6));
                }
                crate::runtime::dns::SessionHostItem::Alias(target) => {
                    let target = strip_ip_brackets(&target)
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if target.parse::<IpAddr>().is_ok() {
                        return Ok(vec![target]);
                    }
                    normalized = target;
                }
            }
        }
        let aliased = normalized != trimmed.trim_end_matches('.').to_ascii_lowercase();
        if let Some(addresses) = self
            .magic_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .hosts
            .get(&normalized)
            .cloned()
        {
            return Ok(order_addresses(addresses, self.prefer_ipv6));
        }
        let split_route = split_dns_route_for(
            &self
                .split_dns
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            &normalized,
        )
        .cloned();
        // The daemon resolves the name; an alias hands it the target. That
        // includes split DNS routes whose resolvers are not plain IP
        // nameservers (for example DoH resolvers of app connectors), which only
        // the daemon can reach.
        let daemon_resolves = match &split_route {
            Some(route) => route.socket_resolvers().is_empty(),
            None => self.custom_dns.is_empty(),
        };
        if daemon_resolves {
            return Ok(if aliased {
                vec![normalized]
            } else {
                Vec::new()
            });
        }
        if let Some(cached) = self
            .dns_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&normalized)
            .filter(|entry| entry.expires > Instant::now())
            .cloned()
        {
            return Ok(order_addresses(cached.addresses, self.prefer_ipv6));
        }
        let started = Instant::now();
        let (addresses, ttl) = match &split_route {
            Some(route) => {
                let servers = route.socket_resolvers();
                let resolved = self
                    .resolve_with_servers(&servers, &normalized, "split DNS")
                    .await?;
                ensure!(
                    !resolved.0.is_empty(),
                    "Tailscale split DNS route `{}` returned no address for `{normalized}`",
                    route.domain
                );
                resolved
            }
            None => {
                let resolved = self
                    .resolve_with_servers(&self.custom_dns, &normalized, "custom DNS")
                    .await?;
                ensure!(
                    !resolved.0.is_empty(),
                    "Tailscale custom DNS returned no address for `{normalized}`"
                );
                resolved
            }
        };
        let cache_ttl = ttl
            .map(|ttl| ttl.min(MAX_DNS_CACHE_TTL))
            .filter(|ttl| !ttl.is_zero());
        let mut cache = self
            .dns_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(expires) = cache_ttl
            .and_then(|ttl| started.checked_add(ttl))
            .filter(|expires| *expires > Instant::now())
        {
            if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                cache.retain(|_, entry| entry.expires > Instant::now());
            }
            if cache.len() >= MAX_DNS_CACHE_ENTRIES
                && let Some(key) = cache.keys().next().cloned()
            {
                cache.remove(&key);
            }
            cache.insert(
                normalized,
                DnsCacheEntry {
                    addresses: addresses.clone(),
                    expires,
                },
            );
        } else {
            cache.remove(&normalized);
        }
        Ok(order_addresses(addresses, self.prefer_ipv6))
    }

    async fn native_probe(&self, timeout: Duration) -> Result<u64> {
        let binaries = Binaries::resolve()?;
        let status = query_daemon_status(
            &binaries,
            &self.runtime_socket.path,
            timeout,
            "native connectivity probe",
        )
        .await?;
        let targets = native_probe_targets(&status, self.prefer_ipv6);
        if !targets.is_empty() {
            let mut probes = tokio::task::JoinSet::new();
            for target in targets.into_iter().take(4) {
                let binary = binaries.tailscale.clone();
                let socket_path = self.runtime_socket.path.clone();
                crate::runtime::dns::spawn_connector_task_in(
                    &mut probes,
                    crate::runtime::dns::inherit_connector_dns(async move {
                        run_peer_probe(&binary, &socket_path, &target, timeout).await
                    }),
                );
            }
            let mut failures = Vec::new();
            while let Some(result) = probes.join_next().await {
                match result {
                    Ok(Ok(latency_ms)) => {
                        probes.abort_all();
                        return Ok(latency_ms);
                    }
                    Ok(Err(error)) => failures.push(format!("{error:#}")),
                    Err(error) => failures.push(format!("probe task failed: {error}")),
                }
            }
            bail!(
                "Tailscale native peer probes failed: {}",
                failures.join("; ")
            );
        }

        let relay = status
            .get("Self")
            .and_then(|value| value.get("Relay"))
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .context("Tailscale has no online peer or home DERP relay to probe")?;
        run_home_derp_probe(
            &binaries.tailscale,
            &self.runtime_socket.path,
            relay,
            timeout,
        )
        .await
    }

    async fn resolve_with_servers(
        &self,
        servers: &[SocketAddr],
        host: &str,
        purpose: &str,
    ) -> Result<(Vec<IpAddr>, Option<Duration>)> {
        let (first_type, second_type) = if self.prefer_ipv6 { (28, 1) } else { (1, 28) };
        let mut addresses = Vec::new();
        let mut min_ttl: Option<Duration> = None;
        let mut failures = Vec::new();
        for server in servers {
            let results = if self.dns_reachability.outside_tailnet(server.ip()) {
                vec![query_direct_dns(*server, host).await]
            } else {
                let (first, second) = tokio::join!(
                    self.query_custom_dns(*server, host, first_type),
                    self.query_custom_dns(*server, host, second_type),
                );
                vec![first, second]
            };
            for result in results {
                match result {
                    Ok(mut answer) => {
                        if !answer.addresses.is_empty() {
                            if let Some(ttl) = answer.ttl {
                                min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
                            }
                            addresses.append(&mut answer.addresses);
                        }
                    }
                    Err(error) => failures.push(format!("{server}: {error:#}")),
                }
            }
            if !addresses.is_empty() {
                break;
            }
        }
        addresses.sort();
        addresses.dedup();
        if addresses.is_empty() && !failures.is_empty() {
            bail!(
                "Tailscale {purpose} resolution of `{host}` failed: {}",
                failures.join("; ")
            );
        }
        Ok((addresses, min_ttl))
    }

    async fn query_custom_dns(
        &self,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<ParsedDnsResponse> {
        tokio::time::timeout(
            DNS_QUERY_TIMEOUT,
            self.query_custom_dns_inner(server, host, query_type),
        )
        .await
        .with_context(|| format!("Tailscale DNS query to {server} timed out"))?
    }

    async fn query_custom_dns_inner(
        &self,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<ParsedDnsResponse> {
        let id = rand::random::<u16>();
        let query = build_dns_query(id, host, query_type)?;
        let control = TcpStream::connect(self.socks_address)
            .await
            .context("connect Tailscale SOCKS5 for DNS")?;
        let mut control = spike_transport::TcpTrafficContext::capture().meter(control);
        super::socks5_handshake(&mut control, None, None).await?;
        let relay = socks5_udp_associate(&mut control).await?;
        let relay = if relay.ip().is_unspecified() {
            SocketAddr::new(self.socks_address.ip(), relay.port())
        } else {
            relay
        };
        let expected_relay = SocketAddr::new(relay.ip().to_canonical(), relay.port());
        let socket = UdpSocket::bind(if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await
        .context("bind Tailscale custom DNS client")?;
        let metered = spike_transport::UdpTrafficContext::capture().meter(&socket);
        let packet = encode_socks5_udp(server, &query);
        metered
            .send_to(&packet, &relay)
            .await
            .with_context(|| format!("send Tailscale DNS query to {server}"))?;
        let mut response = vec![0; 65535];
        let (source, payload) = loop {
            let (length, from) = metered
                .recv_from(&mut response)
                .await
                .with_context(|| format!("receive Tailscale DNS reply from {server}"))?;
            if SocketAddr::new(from.ip().to_canonical(), from.port()) != expected_relay {
                debug!(
                    %from,
                    %expected_relay,
                    "ignoring unexpected UDP packet on Tailscale DNS socket"
                );
                continue;
            }
            break parse_socks5_udp(&response[..length])?;
        };
        ensure!(
            source == server,
            "Tailscale DNS reply came from {source}, expected {server}"
        );
        let parsed = parse_dns_response(payload, id, query_type)?;
        if !parsed.truncated {
            return Ok(parsed);
        }

        let stream = TcpStream::connect(self.socks_address)
            .await
            .context("connect Tailscale SOCKS5 for TCP DNS retry")?;
        let mut stream = spike_transport::TcpTrafficContext::capture().meter(stream);
        super::socks5_handshake(&mut stream, None, None).await?;
        super::socks5_connect(&mut stream, &server.ip().to_string(), server.port()).await?;
        let length = u16::try_from(query.len()).context("Tailscale DNS query is too large")?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(&query).await?;
        let response_length = stream.read_u16().await?;
        let mut response = vec![0; usize::from(response_length)];
        stream.read_exact(&mut response).await?;
        parse_dns_response(&response, id, query_type)
    }
}

fn strip_ip_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(trimmed)
}

async fn query_daemon_status(
    binaries: &Binaries,
    socket_path: &Path,
    timeout: Duration,
    purpose: &str,
) -> Result<serde_json::Value> {
    let value = tokio::time::timeout(timeout, status::query(binaries, socket_path))
        .await
        .with_context(|| format!("Tailscale {purpose} status query timed out"))?
        .with_context(|| format!("query Tailscale status for {purpose}"))?;
    Ok(value)
}

fn native_probe_targets(value: &serde_json::Value, prefer_ipv6: bool) -> Vec<String> {
    let mut peers = value
        .get("Peer")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|peers| peers.values())
        .filter(|peer| {
            peer.get("Online")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                && !peer
                    .get("Expired")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
        })
        .filter_map(|peer| {
            let mut addresses = peer
                .get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)?
                .iter()
                .filter_map(serde_json::Value::as_str)
                .filter_map(|address| address.parse::<IpAddr>().ok())
                .collect::<Vec<_>>();
            addresses.sort_by_key(|address| match (prefer_ipv6, address) {
                (true, IpAddr::V6(_)) | (false, IpAddr::V4(_)) => 0,
                _ => 1,
            });
            let address = addresses.first()?.to_string();
            let direct = peer
                .get("CurAddr")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty());
            let active = peer
                .get("Active")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let name = peer
                .get("DNSName")
                .and_then(serde_json::Value::as_str)
                .or_else(|| peer.get("HostName").and_then(serde_json::Value::as_str))
                .unwrap_or_default()
                .to_ascii_lowercase();
            Some((!direct, !active, name, address))
        })
        .collect::<Vec<_>>();
    peers.sort();
    let mut targets = peers
        .into_iter()
        .map(|(_, _, _, address)| address)
        .collect::<Vec<_>>();
    targets.dedup();
    targets
}

async fn run_peer_probe(
    binary: &OsString,
    socket_path: &Path,
    target: &str,
    timeout: Duration,
) -> Result<u64> {
    let output = tokio::time::timeout(
        timeout,
        Command::new(binary)
            .arg(format!("--socket={}", socket_path.display()))
            .arg("ping")
            .arg("--c=1")
            .arg("--until-direct=false")
            .arg(format!("--timeout={}ms", timeout.as_millis()))
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .managed_output(),
    )
    .await
    .with_context(|| format!("Tailscale peer probe to {target} timed out"))?
    .with_context(|| format!("run Tailscale peer probe to {target}"))?;
    ensure!(
        output.status.success(),
        "Tailscale peer probe to {target} failed with {}",
        output.status
    );
    parse_ping_latency_ms(&String::from_utf8_lossy(&output.stdout))
        .with_context(|| format!("parse Tailscale peer probe result for {target}"))
}

async fn run_home_derp_probe(
    binary: &OsString,
    socket_path: &Path,
    relay: &str,
    timeout: Duration,
) -> Result<u64> {
    let started = Instant::now();
    let output = tokio::time::timeout(
        timeout,
        Command::new(binary)
            .arg(format!("--socket={}", socket_path.display()))
            .arg("debug")
            .arg("derp")
            .arg(relay)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .managed_output(),
    )
    .await
    .with_context(|| format!("Tailscale home DERP probe for {relay} timed out"))?
    .with_context(|| format!("run Tailscale home DERP probe for {relay}"))?;
    ensure!(
        output.status.success(),
        "Tailscale home DERP probe for {relay} failed with {}",
        output.status
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("parse Tailscale home DERP probe JSON")?;
    let errors = report
        .get("Errors")
        .and_then(serde_json::Value::as_array)
        .map(|errors| {
            errors
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    ensure!(
        errors.is_empty(),
        "Tailscale home DERP probe failed: {}",
        errors.join("; ")
    );
    Ok(started
        .elapsed()
        .as_millis()
        .max(1)
        .min(u128::from(u64::MAX)) as u64)
}

fn parse_ping_latency_ms(output: &str) -> Result<u64> {
    let token = output
        .lines()
        .find_map(|line| line.rsplit_once(" in ").map(|(_, value)| value.trim()))
        .context("Tailscale ping output has no latency")?;
    let (number, multiplier) = if let Some(number) = token.strip_suffix("ms") {
        (number, 1.0)
    } else if let Some(number) = token.strip_suffix("us") {
        (number, 0.001)
    } else if let Some(number) = token.strip_suffix("µs") {
        (number, 0.001)
    } else if let Some(number) = token.strip_suffix("ns") {
        (number, 0.000_001)
    } else if let Some(number) = token.strip_suffix('s') {
        (number, 1_000.0)
    } else {
        bail!("unsupported Tailscale ping duration `{token}`");
    };
    let milliseconds = number
        .parse::<f64>()
        .with_context(|| format!("invalid Tailscale ping duration `{token}`"))?
        * multiplier;
    ensure!(
        milliseconds.is_finite() && milliseconds >= 0.0,
        "invalid Tailscale ping duration `{token}`"
    );
    Ok(milliseconds.ceil().max(1.0).min(u64::MAX as f64) as u64)
}

fn order_addresses(mut addresses: Vec<IpAddr>, prefer_ipv6: bool) -> Vec<String> {
    addresses.sort_by_key(|address| match (prefer_ipv6, address) {
        (true, IpAddr::V6(_)) | (false, IpAddr::V4(_)) => 0,
        _ => 1,
    });
    addresses
        .into_iter()
        .map(|address| address.to_string())
        .collect()
}

impl Drop for TailscaleSession {
    fn drop(&mut self) {
        if let Ok(child) = self.child.get_mut()
            && let Some(child) = child.take()
        {
            drop(child);
        }
    }
}

struct OwnedTailscaleStream {
    stream: spike_transport::MeteredStream<TcpStream>,
    _session: Arc<TailscaleSession>,
    _lease: TailscaleSessionLease,
}

impl AsyncRead for OwnedTailscaleStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for OwnedTailscaleStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn status_string(value: Option<&serde_json::Value>) -> Option<String> {
    value
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(bounded_status_text)
}

fn status_strings(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| status_string(Some(value)))
        .take(MAX_STATUS_ADDRESSES)
        .collect()
}

fn bounded_status_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect()
}

fn spawn_dynamic_route_monitor(
    binaries: Binaries,
    socket_path: PathBuf,
    sink: Option<Arc<DynamicRouteSink>>,
    short_names: bool,
    timeout: Duration,
    session: Weak<TailscaleSession>,
) {
    crate::runtime::dns::spawn_connector_task(crate::runtime::dns::inherit_connector_dns(
        async move {
            let mut interval = tokio::time::interval(DYNAMIC_ROUTE_POLL_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(session) = session.upgrade() else {
                    return;
                };
                if session.is_closed() {
                    if let Some(sink) = sink.as_ref() {
                        sink.clear();
                    }
                    return;
                }
                let magic_dns = Arc::clone(&session.magic_dns);
                let split_dns = Arc::clone(&session.split_dns);
                let dns_reachability = Arc::clone(&session.dns_reachability);
                drop(session);
                if let Err(error) = refresh_dynamic_routes(
                    &binaries,
                    &socket_path,
                    StatusTargets {
                        sink: sink.as_deref(),
                        magic_dns: &magic_dns,
                        split_dns: &split_dns,
                        dns_reachability: &dns_reachability,
                        short_names,
                    },
                    timeout,
                )
                .await
                {
                    warn!(
                        policy = sink.as_ref().map_or("", |sink| sink.policy.as_str()),
                        error = %format!("{error:#}"),
                        "refresh Tailscale dynamic policy routes failed; retaining previous routes"
                    );
                }
            }
        },
    ));
}

pub fn hex_prefix(bytes: &[u8], characters: usize) -> String {
    let encoded = hex::encode(bytes);
    encoded[..characters.min(encoded.len())].to_string()
}
