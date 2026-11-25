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
pub(crate) mod staging;
mod status;

#[cfg(all(test, target_os = "macos"))]
mod traffic_tests;

const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const DEFAULT_MTU: u16 = 1280;
const MIN_MTU: u16 = 576;
const MAX_MTU: u16 = 1420;
const MAX_POOLED_SESSIONS: usize = 64;
const INITIALIZATION_ALLOWANCE: Duration = Duration::from_secs(10);
const DAEMON_POLL_INTERVAL: Duration = Duration::from_millis(100);
const EXIT_NODE_POLL_INTERVAL: Duration = Duration::from_millis(100);
const POLICY_PROXY_HEADER_LIMIT: usize = 16 * 1024;
const DYNAMIC_ROUTE_POLL_INTERVAL: Duration = Duration::from_secs(15);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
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

fn parse_dns_servers(value: &str) -> Result<Vec<SocketAddr>> {
    let mut servers = Vec::new();
    for value in value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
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
        !servers.is_empty(),
        "Tailscale dns-server must not be empty"
    );
    Ok(servers)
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
            IpAddr::V4(address) => u32::from(address) & (u32::MAX >> prefix) != 0,
            IpAddr::V6(address) => u128::from(address) & (u128::MAX >> prefix) != 0,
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

struct PolicyHttpProxy {
    address: SocketAddr,
    dials: Arc<RwLock<ProxyDials>>,
    /// Whether DERP and control connections use policy dials rather than
    /// the direct dial.
    routed: (bool, bool),
    task: JoinHandle<()>,
}

struct ProxyDials {
    derp: UnderlyingDial,
    control: UnderlyingDial,
}

fn direct_transport_dial(dial_options: super::DialOptions) -> UnderlyingDial {
    Arc::new(move |host: String, port: u16| {
        Box::pin(async move {
            Ok(AnyStream::new(
                super::tcp_connect(&host, port, dial_options)
                    .await
                    .with_context(|| format!("direct Tailscale transport to {host}:{port}"))?,
            ))
        })
    })
}

impl PolicyHttpProxy {
    /// Start a proxy when either connection kind routes through a policy, or
    /// when `bound` direct connections must leave through the policy's
    /// interface, which the daemon's own sockets cannot do.
    async fn for_transport(
        transport: PolicyTransportDials,
        direct_dial: UnderlyingDial,
        control_host: String,
        bound: bool,
    ) -> Result<Option<Self>> {
        let routed = (transport.derp.is_some(), transport.control.is_some());
        if routed == (false, false) && !bound {
            return Ok(None);
        }
        let mut proxy = Self::start(
            transport.derp.unwrap_or_else(|| Arc::clone(&direct_dial)),
            transport.control.unwrap_or(direct_dial),
            control_host,
        )
        .await?;
        proxy.routed = routed;
        Ok(Some(proxy))
    }

    async fn start(
        derp_dial: UnderlyingDial,
        control_dial: UnderlyingDial,
        control_host: String,
    ) -> Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind Tailscale policy HTTP proxy")?;
        let address = listener
            .local_addr()
            .context("read Tailscale policy proxy address")?;
        let dials = Arc::new(RwLock::new(ProxyDials {
            derp: derp_dial,
            control: control_dial,
        }));
        let accept_dials = Arc::clone(&dials);
        let task = crate::runtime::dns::spawn_connector_task(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        debug!(%error, "Tailscale policy proxy accept stopped");
                        return;
                    }
                };
                let (derp_dial, control_dial) = {
                    let dials = accept_dials
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    (Arc::clone(&dials.derp), Arc::clone(&dials.control))
                };
                let control_host = control_host.clone();
                crate::runtime::dns::spawn_connector_task(async move {
                    if let Err(error) = serve_policy_proxy_connection(
                        stream,
                        derp_dial,
                        control_dial,
                        &control_host,
                    )
                    .await
                    {
                        debug!(%peer, %error, "Tailscale policy proxy connection failed");
                    }
                });
            }
        });
        Ok(Self {
            address,
            dials,
            routed: (true, true),
            task,
        })
    }

    /// Whether `transport` routes the same connection kinds as this proxy.
    fn accepts(&self, transport: &PolicyTransportDials) -> bool {
        self.routed == (transport.derp.is_some(), transport.control.is_some())
    }

    /// Route later connections through `transport`; established ones stay.
    fn rebind(&self, transport: PolicyTransportDials) {
        let mut dials = self
            .dials
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(derp) = transport.derp {
            dials.derp = derp;
        }
        if let Some(control) = transport.control {
            dials.control = control;
        }
    }
}

impl Drop for PolicyHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_policy_proxy_connection(
    client: TcpStream,
    derp_dial: UnderlyingDial,
    control_dial: UnderlyingDial,
    control_host: &str,
) -> Result<()> {
    let mut client = spike_transport::TcpTrafficContext::capture().meter(client);
    let mut request = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(position) = find_bytes(&request, b"\r\n\r\n") {
            break position + 4;
        }
        ensure!(
            request.len() < POLICY_PROXY_HEADER_LIMIT,
            "Tailscale policy proxy request headers exceed {POLICY_PROXY_HEADER_LIMIT} bytes"
        );
        let mut chunk = [0_u8; 2048];
        let read = client
            .read(&mut chunk)
            .await
            .context("read Tailscale policy proxy request")?;
        ensure!(
            read != 0,
            "Tailscale policy proxy request closed before headers"
        );
        request.extend_from_slice(&chunk[..read]);
    };
    let first_line_end = find_bytes(&request[..header_end], b"\r\n")
        .context("Tailscale policy proxy request has no request line")?;
    let first_line = std::str::from_utf8(&request[..first_line_end])
        .context("Tailscale policy proxy request line is not UTF-8")?;
    let mut fields = first_line.split_whitespace();
    let method = fields.next().context("missing proxy request method")?;
    let target = fields.next().context("missing proxy request target")?;
    let version = fields.next().context("missing proxy HTTP version")?;
    ensure!(fields.next().is_none(), "malformed proxy request line");

    let connect = method.eq_ignore_ascii_case("CONNECT");
    let (host, port, origin_target) = if connect {
        let authority = target
            .parse::<http::uri::Authority>()
            .context("invalid Tailscale CONNECT authority")?;
        (
            authority.host().to_string(),
            authority.port_u16().unwrap_or(443),
            None,
        )
    } else {
        let uri = target
            .parse::<http::Uri>()
            .context("invalid Tailscale absolute proxy URI")?;
        let authority = uri
            .authority()
            .context("absolute proxy URI has no authority")?;
        let port = authority.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });
        let origin = uri.path_and_query().map_or("/", |value| value.as_str());
        (authority.host().to_string(), port, Some(origin.to_string()))
    };

    let mut remote = if host
        .trim_end_matches('.')
        .eq_ignore_ascii_case(control_host)
    {
        control_dial(host.clone(), port)
            .await
            .with_context(|| format!("route Tailscale control connection to {host}:{port}"))?
    } else {
        derp_dial(host.clone(), port)
            .await
            .with_context(|| format!("Tailscale DERP via underlying policy to {host}:{port}"))?
    };

    if connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .context("write Tailscale policy proxy CONNECT response")?;
        if request.len() > header_end {
            remote
                .write_all(&request[header_end..])
                .await
                .context("forward early CONNECT payload")?;
        }
    } else {
        let origin_target = origin_target.context("missing origin-form request target")?;
        let mut rewritten = Vec::with_capacity(request.len());
        rewritten.extend_from_slice(method.as_bytes());
        rewritten.push(b' ');
        rewritten.extend_from_slice(origin_target.as_bytes());
        rewritten.push(b' ');
        rewritten.extend_from_slice(version.as_bytes());
        rewritten.extend_from_slice(&request[first_line_end..]);
        remote
            .write_all(&rewritten)
            .await
            .context("forward Tailscale policy HTTP request")?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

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
        self.touch();
        self.active.fetch_add(1, Ordering::AcqRel);
        TailscaleSessionLease {
            activity: Arc::clone(self),
        }
    }

    fn release_lease(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.touch();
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
    /// `dns-server` and Split DNS nameservers no peer, subnet route or
    /// selected exit node reaches.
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
            session._dynamic_route_sink.as_deref(),
            &session.magic_dns,
            &session.split_dns,
            &session.dns_reachability,
            timeout,
        )
        .await?;
        spawn_dynamic_route_monitor(
            binaries.clone(),
            socket_path,
            session._dynamic_route_sink.clone(),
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
        self.activity.acquire_lease()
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
                if !session.activity.is_idle_for(idle_keepalive) {
                    continue;
                }
                let Ok(mut child) = session.child.lock() else {
                    return;
                };
                if let Some(child) = child.take() {
                    drop(child);
                }
                if let Some(sink) = session._dynamic_route_sink.as_ref() {
                    sink.clear();
                }
                debug!(
                    idle_seconds = idle_keepalive.as_secs(),
                    "stopped idle Tailscale policy session"
                );
                return;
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
        let connect = async {
            let resolved = self.resolve_target(target_host).await?;
            let candidates = if resolved.is_empty() {
                vec![target_host.to_string()]
            } else {
                resolved
            };
            let mut failures = Vec::new();
            for candidate in candidates {
                let result = async {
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
                }
                .await;
                match result {
                    Ok(stream) => {
                        return Ok(AnyStream::new(OwnedTailscaleStream {
                            stream,
                            _session: Arc::clone(self),
                            _lease: lease,
                        }));
                    }
                    Err(error) => failures.push(format!("{candidate}: {error:#}")),
                }
            }
            bail!(
                "Tailscale could not connect to any resolved address for {target_host}:{target_port}: {}",
                failures.join("; ")
            )
        };
        tokio::time::timeout(timeout, connect)
            .await
            .with_context(|| format!("Tailscale dial to {target_host}:{target_port} timed out"))?
    }

    pub(crate) async fn resolve_target(&self, host: &str) -> Result<Vec<String>> {
        if host.parse::<IpAddr>().is_ok() {
            return Ok(Vec::new());
        }
        let mut normalized = host.trim_end_matches('.').to_ascii_lowercase();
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
                    let target = target.trim_end_matches('.').to_ascii_lowercase();
                    if target.parse::<IpAddr>().is_ok() {
                        return Ok(vec![target]);
                    }
                    normalized = target;
                }
            }
        }
        let aliased = normalized != host.trim_end_matches('.').to_ascii_lowercase();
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
        if split_route.is_none() && self.custom_dns.is_empty() {
            // The daemon resolves the name; an alias hands it the target.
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
        let addresses = match &split_route {
            Some(route) => {
                let servers = route.socket_resolvers();
                ensure!(
                    !servers.is_empty(),
                    "Tailscale split DNS route `{}` has no plain IP resolver for `{normalized}`",
                    route.domain
                );
                let addresses = self
                    .resolve_with_servers(&servers, &normalized, "split DNS")
                    .await?;
                ensure!(
                    !addresses.is_empty(),
                    "Tailscale split DNS route `{}` returned no address for `{normalized}`",
                    route.domain
                );
                addresses
            }
            None => {
                let addresses = self
                    .resolve_with_servers(&self.custom_dns, &normalized, "custom DNS")
                    .await?;
                ensure!(
                    !addresses.is_empty(),
                    "Tailscale custom DNS returned no address for `{normalized}`"
                );
                addresses
            }
        };
        let mut cache = self
            .dns_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                expires: Instant::now() + DNS_CACHE_TTL,
            },
        );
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
    ) -> Result<Vec<IpAddr>> {
        let query_types = if self.prefer_ipv6 { [28, 1] } else { [1, 28] };
        let mut addresses = Vec::new();
        let mut failures = Vec::new();
        for server in servers {
            for query_type in query_types {
                match self.query_custom_dns(*server, host, query_type).await {
                    Ok(mut answer) => addresses.append(&mut answer),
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
        Ok(addresses)
    }

    async fn query_custom_dns(
        &self,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<Vec<IpAddr>> {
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
        let (length, _) = tokio::time::timeout(DNS_QUERY_TIMEOUT, metered.recv_from(&mut response))
            .await
            .with_context(|| format!("Tailscale DNS query to {server} timed out"))??;
        let (source, payload) = parse_socks5_udp(&response[..length])?;
        ensure!(
            source == server,
            "Tailscale DNS reply came from {source}, expected {server}"
        );
        let parsed = parse_dns_response(payload, id, query_type)?;
        if !parsed.truncated {
            return Ok(parsed.addresses);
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
        Ok(parse_dns_response(&response, id, query_type)?.addresses)
    }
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

#[cfg(all(test, target_os = "linux"))]
mod parent_death_tests {
    use super::*;

    const HELPER_ENV: &str = "SPIKE_TEST_TAILSCALE_PARENT_DEATH_HELPER";

    #[tokio::test(flavor = "current_thread")]
    async fn tailscale_child_exits_when_runtime_parent_dies() {
        if let Some(pid_file) = std::env::var_os(HELPER_ENV) {
            let mut command = Command::new("sleep");
            command.arg("60");
            crate::runtime::outbound::configure_child_parent_death_signal(&mut command);
            let child = command.spawn().expect("spawn parent-death test child");
            let pid = child.id().expect("test child has a process ID");
            std::fs::write(pid_file, pid.to_string()).expect("publish test child process ID");
            let _child = child;
            std::future::pending::<()>().await;
            unreachable!();
        }

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock follows the Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "spike-tailscale-parent-death-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).expect("create parent-death test directory");
        let pid_file = directory.join("child.pid");
        let mut helper = std::process::Command::new(
            std::env::current_exe().expect("resolve current test executable"),
        )
        .arg("tailscale_child_exits_when_runtime_parent_dies")
        .arg("--nocapture")
        .env(HELPER_ENV, &pid_file)
        .spawn()
        .expect("spawn parent-death test helper");

        let child_pid = loop {
            if let Ok(value) = std::fs::read_to_string(&pid_file) {
                break value
                    .trim()
                    .parse::<i32>()
                    .expect("parse test child process ID");
            }
            assert!(
                helper.try_wait().expect("inspect test helper").is_none(),
                "parent-death test helper exited before publishing its child"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        // SAFETY: helper.id() identifies the owned child process.
        assert_eq!(
            unsafe { libc::kill(helper.id().cast_signed(), libc::SIGKILL) },
            0,
            "kill parent-death test helper"
        );
        helper.wait().expect("reap parent-death test helper");

        for _ in 0..250 {
            // SAFETY: signal zero only checks whether this test-owned PID exists.
            if unsafe { libc::kill(child_pid, 0) } != 0
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                std::fs::remove_file(&pid_file).expect("remove parent-death child PID file");
                std::fs::remove_dir(&directory).expect("remove parent-death test directory");
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // SAFETY: best-effort cleanup of the test-owned child before failing.
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
        }
        let _ = std::fs::remove_file(pid_file);
        let _ = std::fs::remove_dir(directory);
        panic!("Tailscale child {child_pid} survived its runtime parent");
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

static SESSION_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<TailscaleSession>>>> = OnceLock::new();
static SESSION_CONNECT_LOCKS: OnceLock<Mutex<HashMap<PoolKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();
static RUNTIME_STATUS_CACHE: OnceLock<Mutex<RuntimeStatusCache>> = OnceLock::new();
static RUNTIME_STATUS_QUERY_LOCKS: OnceLock<
    Mutex<HashMap<RuntimeStatusCacheKey, Weak<tokio::sync::Mutex<()>>>>,
> = OnceLock::new();

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct RuntimeStatusCacheKey {
    session: usize,
    scope: String,
    config_digest: [u8; 32],
}

#[derive(Clone)]
struct CachedRuntimeStatus {
    status: TailscaleRuntimeStatus,
    recorded_at: Instant,
}

#[derive(Default)]
struct RuntimeStatusCache {
    entries: HashMap<RuntimeStatusCacheKey, CachedRuntimeStatus>,
}

impl RuntimeStatusCache {
    fn get(&mut self, key: &RuntimeStatusCacheKey, now: Instant) -> Option<TailscaleRuntimeStatus> {
        self.entries
            .retain(|_, cached| now.duration_since(cached.recorded_at) < RUNTIME_STATUS_CACHE_TTL);
        self.entries.get(key).map(|cached| cached.status.clone())
    }

    fn insert(&mut self, key: RuntimeStatusCacheKey, status: TailscaleRuntimeStatus, now: Instant) {
        self.entries
            .retain(|_, cached| now.duration_since(cached.recorded_at) < RUNTIME_STATUS_CACHE_TTL);
        if self.entries.len() >= MAX_RUNTIME_STATUS_CACHE_ENTRIES
            && !self.entries.contains_key(&key)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, cached)| cached.recorded_at)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            CachedRuntimeStatus {
                status,
                recorded_at: now,
            },
        );
    }
}

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Arc<TailscaleSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn runtime_status_query_lock(key: &RuntimeStatusCacheKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = RUNTIME_STATUS_QUERY_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_runtime_status(
    key: &RuntimeStatusCacheKey,
    active_connections: usize,
) -> Option<TailscaleRuntimeStatus> {
    let mut status = RUNTIME_STATUS_CACHE
        .get_or_init(|| Mutex::new(RuntimeStatusCache::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(key, Instant::now())?;
    status.active_connections = active_connections;
    Some(status)
}

fn cache_runtime_status(key: RuntimeStatusCacheKey, status: &TailscaleRuntimeStatus) {
    RUNTIME_STATUS_CACHE
        .get_or_init(|| Mutex::new(RuntimeStatusCache::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key, status.clone(), Instant::now());
}

fn session_connect_lock(key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_CONNECT_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_session(key: &PoolKey) -> Option<Arc<TailscaleSession>> {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pool.get(key).is_some_and(|session| session.is_closed()) {
        pool.remove(key);
        super::pool_metrics::telemetry("tailscale").record_rebuild();
    }
    let session = pool.get(key).cloned();
    sync_pool_metrics(&pool);
    if session.is_some() {
        super::pool_metrics::telemetry("tailscale").record_reuse();
    }
    session
}

fn sync_pool_metrics(pool: &HashMap<PoolKey, Arc<TailscaleSession>>) {
    super::pool_metrics::telemetry("tailscale").sync_from_pool_iter(
        pool.values().map(|_| 1),
        pool.values()
            .map(|session| usize::from(session.has_active_leases())),
    );
}

fn invalidate_session(key: &PoolKey, session: &Arc<TailscaleSession>) {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pool
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, session))
    {
        pool.remove(key);
        super::pool_metrics::telemetry("tailscale").record_rebuild();
        sync_pool_metrics(&pool);
    }
}

fn configured_runtime_status(
    config: &TailscaleConfig,
    chained_transport: bool,
) -> TailscaleRuntimeStatus {
    let control_host = config
        .control_url
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| {
            uri.authority()
                .map(|authority| authority.host().to_string())
        })
        .unwrap_or_else(|| "invalid".into());
    let exit_node_selector = match &config.exit_node {
        ExitNodeSelector::None => "none".into(),
        ExitNodeSelector::Auto => "auto".into(),
        ExitNodeSelector::Explicit(selector) => selector.clone(),
    };
    TailscaleRuntimeStatus {
        state: "idle".into(),
        backend_state: None,
        control_host,
        configured_hostname: config.hostname.clone(),
        hostname: None,
        dns_name: None,
        addresses: Vec::new(),
        active_connections: 0,
        transport: if config.derp_only || config.bound_interface || chained_transport {
            "derp_only".into()
        } else {
            "direct_or_relay".into()
        },
        exit_node_selector,
        selected_exit_node: None,
        home_derp: None,
        magic_dns_suffix: None,
        dns_servers: config.dns_servers.iter().map(ToString::to_string).collect(),
        split_dns_routes: Vec::new(),
        unreachable_dns_servers: Vec::new(),
        health_issues: 0,
        peers: Vec::new(),
        error: None,
        auth_warning: None,
    }
}

pub(crate) async fn runtime_status(
    scope: &str,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    chained_transport: bool,
    timeout: Duration,
) -> TailscaleRuntimeStatus {
    let mut report =
        session_runtime_status(scope, config, directories, chained_transport, timeout).await;
    report.auth_warning =
        auth_warning::current(directories, config).map(|problem| problem.as_str().to_string());
    report
}

async fn session_runtime_status(
    scope: &str,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    chained_transport: bool,
    timeout: Duration,
) -> TailscaleRuntimeStatus {
    let mut report = configured_runtime_status(config, chained_transport);
    let session = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(key, _)| {
            key.scope == scope
                && key.config_digest == config.config_digest
                && key.state_dir == directories.state_dir
                && key.runtime_dir == directories.runtime_dir
        })
        .map(|(_, session)| Arc::clone(session));
    let Some(session) = session else {
        return report;
    };
    session
        .populate_runtime_status_report(&mut report, scope, config.config_digest, timeout)
        .await;
    report
}

impl TailscaleSession {
    async fn populate_runtime_status_report(
        self: &Arc<Self>,
        report: &mut TailscaleRuntimeStatus,
        scope: &str,
        config_digest: [u8; 32],
        timeout: Duration,
    ) {
        report.active_connections = self.activity.active.load(Ordering::Acquire);
        report.split_dns_routes = self
            .split_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        report.unreachable_dns_servers = self
            .dns_reachability
            .unreachable()
            .iter()
            .map(ToString::to_string)
            .collect();
        match self.process_state() {
            TailscaleProcessState::Idle => return,
            TailscaleProcessState::Failed(error) => {
                report.state = "failed".into();
                report.error = Some(bounded_status_text(&error));
                return;
            }
            TailscaleProcessState::Running => report.state = "starting".into(),
        }

        let cache_key = RuntimeStatusCacheKey {
            session: Arc::as_ptr(self) as usize,
            scope: scope.to_string(),
            config_digest,
        };
        if let Some(status) = cached_runtime_status(&cache_key, report.active_connections) {
            *report = status;
            return;
        }
        let query_lock = runtime_status_query_lock(&cache_key);
        let _query_guard = query_lock.lock().await;
        report.active_connections = self.activity.active.load(Ordering::Acquire);
        if let Some(status) = cached_runtime_status(&cache_key, report.active_connections) {
            *report = status;
            return;
        }

        match query_daemon_status(
            &self.binaries,
            &self.runtime_socket.path,
            timeout,
            "runtime status",
        )
        .await
        {
            Ok(status) => populate_runtime_status(report, &status),
            Err(error) => {
                report.state = "failed".into();
                report.error = Some(bounded_status_text(&format!("{error:#}")));
            }
        }
        cache_runtime_status(cache_key, report);
    }
}

fn populate_runtime_status(report: &mut TailscaleRuntimeStatus, value: &serde_json::Value) {
    report.backend_state = value
        .get("BackendState")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    report.state = match report.backend_state.as_deref() {
        Some("Running") => "ready",
        Some("Starting") | None => "starting",
        Some("NeedsLogin") | Some("Stopped") | Some("NoState") => "failed",
        Some(_) => "starting",
    }
    .into();
    report.addresses = status_strings(value.get("TailscaleIPs"));
    let local = value.get("Self").unwrap_or(&serde_json::Value::Null);
    report.hostname = status_string(local.get("HostName"));
    report.dns_name = status_string(local.get("DNSName"));
    if report.addresses.is_empty() {
        report.addresses = status_strings(local.get("TailscaleIPs"));
    }
    report.home_derp = status_string(local.get("Relay"));
    report.magic_dns_suffix = value
        .get("CurrentTailnet")
        .and_then(|tailnet| status_string(tailnet.get("MagicDNSSuffix")));
    report.health_issues = value
        .get("Health")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    report.selected_exit_node = value.get("ExitNodeStatus").and_then(|status| {
        status_string(status.get("DNSName"))
            .or_else(|| status_string(status.get("HostName")))
            .or_else(|| {
                status_strings(status.get("TailscaleIPs"))
                    .into_iter()
                    .next()
            })
    });
    let mut peers = value
        .get("Peer")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|peers| peers.values())
        .map(|peer| {
            let endpoint = status_string(peer.get("CurAddr"));
            let relay = status_string(peer.get("Relay"));
            let online = peer
                .get("Online")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let path = if endpoint.is_some() {
                "direct"
            } else if relay.is_some() {
                "relay"
            } else if online {
                "unknown"
            } else {
                "offline"
            };
            TailscalePeerStatus {
                name: status_string(peer.get("DNSName"))
                    .or_else(|| status_string(peer.get("HostName")))
                    .unwrap_or_else(|| "unnamed".into()),
                addresses: status_strings(peer.get("TailscaleIPs")),
                online,
                active: peer
                    .get("Active")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                path: path.into(),
                endpoint,
                relay,
                last_handshake: status_string(peer.get("LastHandshake"))
                    .filter(|value| !value.starts_with("0001-")),
                exit_node_candidate: peer
                    .get("ExitNodeOption")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            }
        })
        .collect::<Vec<_>>();
    peers.sort_by(|left, right| left.name.cmp(&right.name));
    peers.truncate(MAX_STATUS_PEERS);
    report.peers = peers;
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

pub(crate) async fn session_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
) -> Result<Arc<TailscaleSession>> {
    let SessionRequest {
        scope,
        config,
        dial_options,
        transport,
        dynamic_route_sink,
        host_resolver,
    } = request;
    let bind_host_resolver = |session: &Arc<TailscaleSession>| {
        if let Some(resolver) = host_resolver.clone() {
            session.bind_host_resolver(resolver);
        }
    };
    let binaries = Binaries::resolve()?;
    let key = PoolKey {
        scope,
        config_digest: config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled.clone(),
        tailscale: binaries.tailscale.clone(),
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    if let Some(session) = cached_session(&key) {
        bind_host_resolver(&session);
        return Ok(session);
    }
    let connect_lock = session_connect_lock(&key);
    let _guard = connect_lock.lock().await;
    if let Some(session) = cached_session(&key) {
        bind_host_resolver(&session);
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("tailscale");
    telemetry.record_miss();
    let session = TailscaleSession::start(
        &key,
        &config,
        &binaries,
        directories,
        dial_options,
        transport,
        dynamic_route_sink,
    )
    .await
    .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    bind_host_resolver(&session);
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pool.retain(|_, candidate| !candidate.is_closed());
    if pool.len() >= MAX_POOLED_SESSIONS
        && let Some(candidate) = pool
            .iter()
            .max_by_key(|(_, session)| session.eviction_key())
            .map(|(candidate, _)| candidate.clone())
    {
        pool.remove(&candidate);
        telemetry.record_eviction();
    }
    pool.insert(key, Arc::clone(&session));
    sync_pool_metrics(&pool);
    telemetry.record_created();
    Ok(session)
}

pub(crate) async fn native_probe_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
    probe_timeout: Duration,
) -> Result<u64> {
    let budget = probe_timeout.saturating_add(INITIALIZATION_ALLOWANCE);
    tokio::time::timeout(budget, async {
        let session = session_reused(request, directories).await?;
        session.native_probe(probe_timeout).await
    })
    .await
    .context("Tailscale native probe exceeded initialization and probe budget")?
}

pub(crate) async fn dial_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let binaries = Binaries::resolve()?;
    let dial_options = request.dial_options;
    let key = PoolKey {
        scope: request.scope.clone(),
        config_digest: request.config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled,
        tailscale: binaries.tailscale,
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    let session = session_reused(request.clone(), directories).await?;
    match session
        .connect(target_host, target_port, dial_options.timeout)
        .await
    {
        Ok(stream) => Ok(stream),
        Err(first_error) if session.is_closed() => {
            warn!(
                error = %format!("{first_error:#}"),
                target_host,
                target_port,
                "Tailscale daemon exited during SOCKS5 dial; rebuilding session"
            );
            invalidate_session(&key, &session);
            super::pool_metrics::telemetry("tailscale")
                .record_failure(super::pool_metrics::PoolFailure::Stale);
            let retry = session_reused(request, directories).await?;
            retry
                .connect(target_host, target_port, dial_options.timeout)
                .await
                .with_context(|| format!("Tailscale retry after: {first_error:#}"))
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pool.retain(|key, _| !key.scope.starts_with(prefix));
    sync_pool_metrics(&pool);
}

/// A session shared with a replacement engine, waiting to be bound to it.
pub(crate) struct SessionRebinding {
    session: Arc<TailscaleSession>,
    key: PoolKey,
    transport: PolicyTransportDials,
    router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
}

impl TailscaleSession {
    fn bind_host_resolver(&self, resolver: Arc<crate::runtime::dns::DnsResolver>) {
        self.host_resolver.store(Some(resolver));
    }

    fn eviction_key(&self) -> (bool, Duration) {
        (
            self.activity.active.load(Ordering::Acquire) == 0,
            self.activity.idle_for(),
        )
    }

    fn accepts_rebind(&self, transport: &PolicyTransportDials, has_router: bool) -> bool {
        let transport_matches = self._policy_proxy.as_ref().map_or(
            transport.derp.is_none() && transport.control.is_none(),
            |proxy| proxy.accepts(transport),
        );
        transport_matches && self._dynamic_route_sink.is_some() == has_router
    }

    fn rebind(
        &self,
        transport: PolicyTransportDials,
        router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
    ) {
        if let Some(proxy) = self._policy_proxy.as_ref() {
            proxy.rebind(transport);
        }
        if let (Some(sink), Some(router)) = (self._dynamic_route_sink.as_ref(), router) {
            sink.retarget(router);
        }
    }
}

impl SessionRebinding {
    /// Pool the session under `scope` too, unless a live session holds it.
    pub(crate) fn alias(&self, scope: String) {
        let key = PoolKey {
            scope,
            ..self.key.clone()
        };
        let mut pool = session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.get(&key).is_some_and(|current| !current.is_closed()) {
            return;
        }
        pool.insert(key, Arc::clone(&self.session));
        sync_pool_metrics(&pool);
    }

    /// Apply the replacement snapshot's `[Host]` section to the session's lookups.
    pub(crate) fn bind_host_resolver(&self, resolver: Arc<crate::runtime::dns::DnsResolver>) {
        self.session.bind_host_resolver(resolver);
    }

    /// Route the session's control and DERP connections, and its MagicDNS
    /// routes, through the replacement engine.
    pub(crate) fn apply(self) {
        self.session.rebind(self.transport, self.router);
    }
}

/// Share the running session pooled under `previous_scope` under `scope`
/// as well, when its section, directories, binaries and physical dial are
/// unchanged and the new transport routes the same connection kinds.
pub(crate) fn adopt_session(
    previous_scope: String,
    scope: String,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    dial_options: super::DialOptions,
    transport: PolicyTransportDials,
    router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
) -> Option<SessionRebinding> {
    let binaries = Binaries::resolve().ok()?;
    let key = |scope| PoolKey {
        scope,
        config_digest: config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled.clone(),
        tailscale: binaries.tailscale.clone(),
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let session = pool
        .get(&key(previous_scope))
        .filter(|session| !session.is_closed())
        .cloned()?;
    if !session.accepts_rebind(&transport, router.is_some()) {
        return None;
    }
    let scope = key(scope);
    if pool.get(&scope).is_some_and(|current| !current.is_closed()) {
        return None;
    }
    pool.insert(scope.clone(), Arc::clone(&session));
    sync_pool_metrics(&pool);
    Some(SessionRebinding {
        session,
        key: scope,
        transport,
        router,
    })
}

pub(crate) fn shutdown_sessions() {
    session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

fn parse_socks_listener(line: &str) -> Option<SocketAddr> {
    let marker = "SOCKS5 listening on ";
    let address = line.split_once(marker)?.1.split_whitespace().next()?;
    address.parse().ok()
}

fn ensure_daemon_alive(child: &mut Child) -> Result<()> {
    match child.try_wait().context("inspect Tailscale daemon")? {
        None => Ok(()),
        Some(status) => bail!("Tailscale daemon exited during startup with {status}"),
    }
}

async fn configure_daemon(
    binaries: &Binaries,
    config: &TailscaleConfig,
    socket_path: &Path,
    state_directory: &Path,
    timeout: Duration,
    observe: impl FnMut(registration::Progress) -> Result<()>,
) -> Result<()> {
    register_daemon(
        binaries,
        config,
        socket_path,
        state_directory,
        timeout,
        RegistrationPurpose::Runtime,
        observe,
    )
    .await?;
    status::wait_for_running(binaries, socket_path, timeout).await?;
    if config.exit_node == ExitNodeSelector::Auto {
        configure_automatic_exit_node(binaries, socket_path, timeout + INITIALIZATION_ALLOWANCE)
            .await?;
    }
    Ok(())
}

// Registration is shared with draft authorization; exit-node discovery belongs
// to runtime configuration and is not proof of a completed login.
enum RegistrationPurpose {
    Runtime,
    Authorization,
}

/// Peers reach this node only when the runtime configuration allows it;
/// draft authorization never accepts incoming connections.
fn peer_access_args(config: &TailscaleConfig, purpose: &RegistrationPurpose) -> [String; 3] {
    let runtime = matches!(purpose, RegistrationPurpose::Runtime);
    [
        format!("--shields-up={}", !(runtime && config.peer_access())),
        format!(
            "--advertise-exit-node={}",
            runtime && config.advertise_exit_node
        ),
        format!(
            "--advertise-routes={}",
            if runtime {
                config.advertise_routes.join(",")
            } else {
                String::new()
            }
        ),
    ]
}

async fn register_daemon(
    binaries: &Binaries,
    config: &TailscaleConfig,
    socket_path: &Path,
    state_directory: &Path,
    timeout: Duration,
    purpose: RegistrationPurpose,
    observe: impl FnMut(registration::Progress) -> Result<()>,
) -> Result<()> {
    let auth_file = match config.auth_key.as_deref() {
        Some(auth_key) => Some(AuthKeyFile::create(state_directory, auth_key)?),
        None => None,
    };
    let command_timeout = timeout + INITIALIZATION_ALLOWANCE;
    let mut command = Command::new(&binaries.tailscale);
    command
        .arg(format!("--socket={}", socket_path.display()))
        .arg("up")
        .arg("--reset")
        .arg("--json")
        .arg(format!("--timeout={}ms", command_timeout.as_millis()))
        .arg(match purpose {
            RegistrationPurpose::Runtime => "--accept-dns=true",
            RegistrationPurpose::Authorization => "--accept-dns=false",
        })
        .arg(match purpose {
            RegistrationPurpose::Runtime => "--accept-routes=true",
            RegistrationPurpose::Authorization => "--accept-routes=false",
        })
        .args(peer_access_args(config, &purpose))
        .arg("--report-posture=false")
        .arg(format!("--login-server={}", config.control_url))
        .arg(format!(
            "--exit-node={}",
            match (&purpose, &config.exit_node) {
                (RegistrationPurpose::Runtime, ExitNodeSelector::Explicit(selector)) =>
                    selector.as_str(),
                _ => "",
            }
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    command.arg("--netfilter-mode=off");
    if let Some(hostname) = config.hostname.as_deref() {
        command.arg(format!("--hostname={hostname}"));
    }
    if let Some(auth_file) = auth_file.as_ref() {
        command.arg(format!("--auth-key=file:{}", auth_file.path.display()));
    }
    let cleanups = auth_file
        .map(AuthKeyFile::defer_cleanup)
        .into_iter()
        .collect();
    let (status, auth_key_problem) = tokio::time::timeout(
        command_timeout + Duration::from_secs(1),
        registration::run(&mut command, cleanups, observe),
    )
    .await
    .context("Tailscale registration command timed out")?
    .with_context(|| {
        format!(
            "run official Tailscale CLI `{}`; install tailscale or set SPIKE_TAILSCALE",
            Path::new(&binaries.tailscale).display()
        )
    })?;
    if !status.success() {
        if config.interactive_login {
            bail!(
                "Tailscale interactive-login state is not authorized; complete login with the same state directory or use auth-key"
            );
        }
        if let Some(problem) = auth_key_problem.filter(|_| config.auth_key.is_some()) {
            return Err(anyhow::Error::new(problem)
                .context(format!("Tailscale registration failed with {status}")));
        }
        bail!("Tailscale registration failed with {status}");
    }
    Ok(())
}

async fn configure_automatic_exit_node(
    binaries: &Binaries,
    socket_path: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let selected = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Tailscale exit-node=auto did not discover exactly one online exit node before timeout"
        );
        let value = query_daemon_status(binaries, socket_path, remaining, "exit-node=auto").await?;
        match automatic_exit_node(&value) {
            Ok(selected) => break selected,
            Err(_) => tokio::time::sleep(EXIT_NODE_POLL_INTERVAL.min(remaining)).await,
        }
    };
    let output = tokio::time::timeout(
        timeout,
        Command::new(&binaries.tailscale)
            .arg(format!("--socket={}", socket_path.display()))
            .arg("set")
            .arg(format!("--exit-node={selected}"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .managed_output(),
    )
    .await
    .context("Tailscale exit-node=auto selection timed out")?
    .context("select automatic Tailscale exit node")?;
    ensure!(
        output.status.success(),
        "Tailscale failed to select automatic exit node with {}",
        output.status
    );
    Ok(())
}

async fn socks5_udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<SocketAddr> {
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header[..2]).await?;
    ensure!(
        header[0] == 0x05,
        "invalid Tailscale SOCKS5 UDP response version"
    );
    if header[1] != 0x00 {
        return Err(
            anyhow::Error::new(super::Socks5Rejected { code: header[1] })
                .context("Tailscale SOCKS5 UDP associate failed"),
        );
    }
    stream.read_exact(&mut header[2..]).await?;
    match header[3] {
        0x01 => {
            let mut address = [0_u8; 6];
            stream.read_exact(&mut address).await?;
            Ok(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                u16::from_be_bytes([address[4], address[5]]),
            ))
        }
        0x04 => {
            let mut address = [0_u8; 18];
            stream.read_exact(&mut address).await?;
            let ip: [u8; 16] = address[..16].try_into().expect("fixed IPv6 length");
            Ok(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes([address[16], address[17]]),
            ))
        }
        0x03 => bail!("Tailscale SOCKS5 UDP relay returned a domain address"),
        atyp => bail!("Tailscale SOCKS5 UDP relay returned unknown address type {atyp}"),
    }
}

fn encode_socks5_udp(destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0];
    match destination.ip() {
        IpAddr::V4(address) => {
            packet.push(0x01);
            packet.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            packet.push(0x04);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&destination.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn parse_socks5_udp(packet: &[u8]) -> Result<(SocketAddr, &[u8])> {
    ensure!(
        packet.len() >= 4 && packet[0..3] == [0, 0, 0],
        "invalid Tailscale SOCKS5 UDP packet"
    );
    match packet[3] {
        0x01 => {
            ensure!(packet.len() >= 10, "short Tailscale SOCKS5 IPv4 UDP packet");
            Ok((
                SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        packet[4], packet[5], packet[6], packet[7],
                    )),
                    u16::from_be_bytes([packet[8], packet[9]]),
                ),
                &packet[10..],
            ))
        }
        0x04 => {
            ensure!(packet.len() >= 22, "short Tailscale SOCKS5 IPv6 UDP packet");
            let address: [u8; 16] = packet[4..20].try_into().expect("checked IPv6 length");
            Ok((
                SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(address)),
                    u16::from_be_bytes([packet[20], packet[21]]),
                ),
                &packet[22..],
            ))
        }
        atyp => bail!("unsupported Tailscale SOCKS5 UDP address type {atyp}"),
    }
}

fn build_dns_query(id: u16, host: &str, query_type: u16) -> Result<Vec<u8>> {
    let mut query = Vec::with_capacity(host.len() + 32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0; 6]);
    let mut encoded = 1usize;
    for label in host.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid Tailscale DNS label in `{host}`"
        );
        encoded += label.len() + 1;
        ensure!(encoded <= 255, "Tailscale DNS name `{host}` is too long");
        query.push(u8::try_from(label.len()).expect("DNS label length checked"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Ok(query)
}

struct ParsedDnsResponse {
    addresses: Vec<IpAddr>,
    truncated: bool,
}

fn parse_dns_response(message: &[u8], id: u16, query_type: u16) -> Result<ParsedDnsResponse> {
    ensure!(message.len() >= 12, "short Tailscale DNS response");
    ensure!(
        u16::from_be_bytes([message[0], message[1]]) == id,
        "Tailscale DNS response ID mismatch"
    );
    let flags = u16::from_be_bytes([message[2], message[3]]);
    ensure!(
        flags & 0x8000 != 0,
        "Tailscale DNS packet is not a response"
    );
    ensure!(
        flags & 0x000f == 0,
        "Tailscale DNS response returned rcode {}",
        flags & 0x000f
    );
    let questions = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_dns_name(message, offset)?;
        ensure!(
            offset + 4 <= message.len(),
            "truncated Tailscale DNS question"
        );
        offset += 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        offset = skip_dns_name(message, offset)?;
        ensure!(
            offset + 10 <= message.len(),
            "truncated Tailscale DNS answer header"
        );
        let record_type = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let class = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
        let length = usize::from(u16::from_be_bytes([
            message[offset + 8],
            message[offset + 9],
        ]));
        offset += 10;
        let end = offset
            .checked_add(length)
            .context("Tailscale DNS answer length overflow")?;
        ensure!(end <= message.len(), "truncated Tailscale DNS answer data");
        match (class, record_type, length) {
            (1, 1, 4) if query_type == 1 => addresses.push(IpAddr::V4(std::net::Ipv4Addr::new(
                message[offset],
                message[offset + 1],
                message[offset + 2],
                message[offset + 3],
            ))),
            (1, 28, 16) if query_type == 28 => {
                let address: [u8; 16] = message[offset..end]
                    .try_into()
                    .expect("AAAA length checked");
                addresses.push(IpAddr::V6(std::net::Ipv6Addr::from(address)));
            }
            _ => {}
        }
        offset = end;
    }
    Ok(ParsedDnsResponse {
        addresses,
        truncated: flags & 0x0200 != 0,
    })
}

fn skip_dns_name(message: &[u8], mut offset: usize) -> Result<usize> {
    loop {
        let length = *message
            .get(offset)
            .context("truncated Tailscale DNS name")?;
        if length & 0xc0 == 0xc0 {
            ensure!(
                offset + 2 <= message.len(),
                "truncated Tailscale DNS name pointer"
            );
            return Ok(offset + 2);
        }
        ensure!(length & 0xc0 == 0, "invalid Tailscale DNS name label");
        offset += 1;
        if length == 0 {
            return Ok(offset);
        }
        offset = offset
            .checked_add(usize::from(length))
            .context("Tailscale DNS name overflow")?;
        ensure!(
            offset <= message.len(),
            "truncated Tailscale DNS name label"
        );
    }
}

fn automatic_exit_node(value: &serde_json::Value) -> Result<String> {
    let mut candidates = Vec::new();
    if let Some(peers) = value.get("Peer").and_then(serde_json::Value::as_object) {
        for peer in peers.values() {
            if !peer
                .get("ExitNodeOption")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || !peer
                    .get("Online")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            {
                continue;
            }
            let Some(address) = peer
                .get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .and_then(|addresses| addresses.first())
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            candidates.push(address.to_string());
        }
    }
    ensure!(
        candidates.len() == 1,
        "Tailscale exit-node=auto requires exactly one online exit node, found {}",
        candidates.len()
    );
    Ok(candidates.remove(0))
}

async fn refresh_dynamic_routes(
    binaries: &Binaries,
    socket_path: &Path,
    sink: Option<&DynamicRouteSink>,
    magic_dns: &RwLock<MagicDnsRecords>,
    split_dns: &RwLock<Vec<SplitDnsRoute>>,
    dns_reachability: &dns_reachability::DnsReachability,
    timeout: Duration,
) -> Result<()> {
    let value = query_daemon_status(binaries, socket_path, timeout, "dynamic routes").await?;
    *magic_dns
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = magic_dns_from_status(&value);
    // DNS routes come from a separate daemon query; a daemon that cannot
    // report them keeps the previous routes instead of failing the session.
    match tokio::time::timeout(timeout, status::query_dns(binaries, socket_path)).await {
        Ok(Ok(dns)) => {
            *split_dns
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                split_dns_routes_from_status(&dns);
        }
        Ok(Err(error)) => debug!(
            error = %format!("{error:#}"),
            "Tailscale DNS status is unavailable; retaining split DNS routes"
        ),
        Err(_) => debug!("Tailscale DNS status query timed out; retaining split DNS routes"),
    }
    dns_reachability.update(
        &value,
        &split_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    if let Some(sink) = sink {
        let routes = dynamic_routes_from_status(&value);
        let route_count = routes.addresses.len();
        let suffix_count = routes.domain_suffixes.len();
        ensure!(sink.replace(routes), "Tailscale route consumer stopped");
        debug!(
            policy = %sink.policy,
            route_count,
            suffix_count,
            "refreshed Tailscale dynamic policy routes"
        );
    }
    Ok(())
}

fn spawn_dynamic_route_monitor(
    binaries: Binaries,
    socket_path: PathBuf,
    sink: Option<Arc<DynamicRouteSink>>,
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
                    sink.as_deref(),
                    &magic_dns,
                    &split_dns,
                    &dns_reachability,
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

fn dynamic_routes_from_status(
    value: &serde_json::Value,
) -> crate::runtime::network::DynamicPolicyRoutes {
    let mut routes = crate::runtime::network::DynamicPolicyRoutes::default();
    if let Some(suffix) = value
        .get("CurrentTailnet")
        .and_then(|tailnet| tailnet.get("MagicDNSSuffix"))
        .and_then(serde_json::Value::as_str)
        .map(|suffix| suffix.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|suffix| !suffix.is_empty())
    {
        routes.domain_suffixes.push(suffix);
    }
    if let Some(peers) = value.get("Peer").and_then(serde_json::Value::as_object) {
        routes.addresses.extend(peers.values().flat_map(|peer| {
            peer.get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .filter_map(|address| address.parse::<IpAddr>().ok())
        }));
    }
    routes
}

/// Split DNS routes from `tailscale dns status --json`. Routes without a
/// resolver only suppress forwarding in the daemon and are not listed.
fn split_dns_routes_from_status(value: &serde_json::Value) -> Vec<SplitDnsRoute> {
    let mut routes = value
        .get("SplitDNSRoutes")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(domain, resolvers)| {
            let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return None;
            }
            let mut addresses = resolvers
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|resolver| status_string(resolver.get("Addr")))
                .collect::<Vec<_>>();
            addresses.dedup();
            addresses.truncate(MAX_SPLIT_DNS_RESOLVERS);
            (!addresses.is_empty()).then(|| SplitDnsRoute {
                domain: bounded_status_text(&domain),
                resolvers: addresses,
            })
        })
        .collect::<Vec<_>>();
    routes.sort_by(|left, right| left.domain.cmp(&right.domain));
    routes.dedup_by(|left, right| left.domain == right.domain);
    routes.truncate(MAX_SPLIT_DNS_ROUTES);
    routes
}

fn magic_dns_from_status(value: &serde_json::Value) -> MagicDnsRecords {
    let mut records = MagicDnsRecords::default();
    let mut insert = |node: &serde_json::Value| {
        let Some(name) = node
            .get("DNSName")
            .and_then(serde_json::Value::as_str)
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
            .filter(|name| !name.is_empty())
        else {
            return;
        };
        let addresses = node
            .get("TailscaleIPs")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter_map(|address| address.parse::<IpAddr>().ok())
            .collect::<Vec<_>>();
        if !addresses.is_empty() {
            records.hosts.insert(name, addresses);
        }
    };
    if let Some(self_node) = value.get("Self") {
        insert(self_node);
    }
    if let Some(peers) = value.get("Peer").and_then(serde_json::Value::as_object) {
        for peer in peers.values() {
            insert(peer);
        }
    }
    let mut self_addresses = status_strings(value.get("TailscaleIPs"));
    if self_addresses.is_empty() {
        self_addresses =
            status_strings(value.get("Self").and_then(|node| node.get("TailscaleIPs")));
    }
    records.self_addresses = self_addresses
        .iter()
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .collect();
    records
}

/// Address records of every live session, so data-plane paths can recognise
/// this node's own tailnet addresses. Dead sessions are pruned on register.
static SESSION_RECORDS: OnceLock<Mutex<Vec<Weak<RwLock<MagicDnsRecords>>>>> = OnceLock::new();

fn register_session_records(records: &Arc<RwLock<MagicDnsRecords>>) {
    let mut sessions = SESSION_RECORDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    sessions.retain(|session| session.strong_count() > 0);
    sessions.push(Arc::downgrade(records));
}

/// Whether `address` is a tailnet address of a running Tailscale session in
/// this process.
pub(crate) fn is_session_self_address(address: IpAddr) -> bool {
    if !TailscaleConfig::routes_private_address(address) {
        return false;
    }
    let Some(sessions) = SESSION_RECORDS.get() else {
        return false;
    };
    sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .any(|records| {
            records
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .self_addresses
                .contains(&address)
        })
}

struct AuthKeyFile {
    path: PathBuf,
    cleanup: Option<ChildExitCleanup>,
}

impl AuthKeyFile {
    fn create(directory: &Path, auth_key: &str) -> Result<Self> {
        let path = directory.join(format!(".auth-{:016x}", rand::random::<u64>()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(&path).with_context(|| {
            format!(
                "create private Tailscale auth-key file in {}",
                directory.display()
            )
        })?;
        let cleanup_path = path.clone();
        let guard = Self {
            path,
            cleanup: Some(ChildExitCleanup::new(move || {
                remove_file_if_exists(&cleanup_path)
            })),
        };
        file.write_all(auth_key.as_bytes())
            .context("write private Tailscale auth-key file")?;
        file.sync_all()
            .context("sync private Tailscale auth-key file")?;
        Ok(guard)
    }

    fn defer_cleanup(mut self) -> ChildExitCleanup {
        self.cleanup.take().expect("owned auth-key cleanup")
    }
}

struct RuntimeSocket {
    path: PathBuf,
    #[cfg(test)]
    fallback_directory: Option<PathBuf>,
    cleanup: Option<ChildExitCleanup>,
}

impl RuntimeSocket {
    fn new(path: PathBuf, fallback_directory: Option<PathBuf>) -> Self {
        let cleanup_path = path.clone();
        let cleanup_directory = fallback_directory.clone();
        Self {
            path,
            #[cfg(test)]
            fallback_directory,
            cleanup: Some(ChildExitCleanup::new(move || {
                remove_runtime_socket(&cleanup_path)?;
                if let Some(directory) = cleanup_directory {
                    match std::fs::remove_dir(directory) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        result => result?,
                    }
                }
                Ok(())
            })),
        }
    }

    fn defer_cleanup(&mut self) -> ChildExitCleanup {
        self.cleanup.take().expect("owned runtime socket cleanup")
    }
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
fn allocate_socket_path(runtime_directory: &Path, socket_id: &str) -> Result<RuntimeSocket> {
    let filename = format!("ts-{socket_id}-{:08x}.sock", rand::random::<u32>());
    let preferred = runtime_directory.join(&filename);
    if validate_socket_path(&preferred).is_ok() {
        return Ok(RuntimeSocket::new(preferred, None));
    }

    let fallback_directory = std::env::temp_dir().join(format!(
        "spike-ts-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&fallback_directory)
        .with_context(|| {
            format!(
                "create short Tailscale socket directory {}",
                fallback_directory.display()
            )
        })?;
    let fallback = fallback_directory.join("daemon.sock");
    if let Err(error) = validate_socket_path(&fallback) {
        let _ = std::fs::remove_dir(&fallback_directory);
        return Err(error);
    }
    Ok(RuntimeSocket::new(fallback, Some(fallback_directory)))
}

/// The daemon's local API on Windows is a named pipe. Its random name is only
/// a rendezvous: the daemon creates the pipe as its first instance and sets
/// the access itself.
#[cfg(not(unix))]
fn allocate_socket_path(_runtime_directory: &Path, socket_id: &str) -> Result<RuntimeSocket> {
    Ok(RuntimeSocket::new(
        PathBuf::from(format!(
            r"\\.\pipe\spike-ts-{}-{socket_id}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        )),
        None,
    ))
}

#[cfg(unix)]
fn validate_socket_path(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    ensure!(
        path.as_os_str().as_bytes().len() < 104,
        "Tailscale runtime socket path is too long: {}",
        path.display()
    );
    Ok(())
}

#[cfg(unix)]
fn remove_runtime_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => remove_file_if_exists(path),
        Ok(_) => Err(io::Error::other(
            "Refusing to remove non-socket Tailscale runtime path",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// A named pipe disappears with its last server handle.
#[cfg(not(unix))]
fn remove_runtime_socket(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub fn hex_prefix(bytes: &[u8], characters: usize) -> String {
    let encoded = hex::encode(bytes);
    encoded[..characters.min(encoded.len())].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use std::sync::atomic::AtomicUsize;

    #[cfg(unix)]
    struct CleanupFixture(PathBuf);

    #[cfg(unix)]
    impl CleanupFixture {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!("sc-{:016x}", rand::random::<u64>()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }
    }

    #[cfg(unix)]
    impl Drop for CleanupFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_and_fallback_cleanup_wait_for_daemon_exit() {
        let fixture = CleanupFixture::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let directory = fixture.0.join("fallback");
        ensure_private_directory(&directory).unwrap();
        let path = directory.join("daemon.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut child = None;
        context
            .scope(async {
                let mut socket = RuntimeSocket::new(path.clone(), Some(directory.clone()));
                let mut command = Command::new("sh");
                command.args(["-c", "exec sleep 10"]);
                child = Some(
                    ManagedChild::spawn_with_cleanup(
                        &mut command,
                        false,
                        vec![socket.defer_cleanup()],
                    )
                    .unwrap(),
                );
                drop(socket);
                assert!(path.exists());
            })
            .await;
        assert!(
            context
                .children
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        assert!(path.exists());
        drop(listener);
        drop(child);
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!path.exists());
        assert!(!directory.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_registration_keeps_auth_file_until_cli_exit() {
        let fixture = CleanupFixture::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let mut path = None;
        context
            .scope(async {
                let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
                path = Some(auth.path.clone());
                let mut command = Command::new("sh");
                command
                    .args(["-c", "test -r \"$SPIKE_MOCK_AUTH_FILE\" && exec sleep 10"])
                    .env("SPIKE_MOCK_AUTH_FILE", &auth.path);
                let mut output = Box::pin(registration::run(
                    &mut command,
                    vec![auth.defer_cleanup()],
                    |_| Ok(()),
                ));
                tokio::select! {
                    result = &mut output => panic!("mock registration exited early: {result:?}"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                assert!(path.as_ref().unwrap().exists());
                drop(output);
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!path.unwrap().exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn completed_registration_releases_auth_file_after_cli_exit() {
        let fixture = CleanupFixture::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let mut path = None;
        context
            .scope(async {
                let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
                path = Some(auth.path.clone());
                let mut command = Command::new("sh");
                command
                    .args(["-c", "test -r \"$SPIKE_MOCK_AUTH_FILE\""])
                    .env("SPIKE_MOCK_AUTH_FILE", &auth.path);
                let (status, _) =
                    registration::run(&mut command, vec![auth.defer_cleanup()], |_| Ok(()))
                        .await
                        .unwrap();
                assert!(status.success());
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!path.unwrap().exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_and_unpolled_registration_release_auth_files() {
        let fixture = CleanupFixture::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context
            .scope(async {
                for poll in [false, true] {
                    let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
                    let path = auth.path.clone();
                    let mut command = Command::new("/nonexistent-mock-child.example.test");
                    let output =
                        registration::run(&mut command, vec![auth.defer_cleanup()], |_| Ok(()));
                    if poll {
                        assert!(output.await.is_err());
                    } else {
                        drop(output);
                    }
                    assert!(!path.exists());
                }
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replaced_socket_is_preserved_and_retirement_fails() {
        for started in [false, true] {
            let fixture = CleanupFixture::new();
            let context = crate::runtime::dns::ConnectorDnsContext::new(None);
            let path = fixture.0.join("daemon.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            context
                .scope(async {
                    let mut socket = RuntimeSocket::new(path.clone(), None);
                    let child = if started {
                        let mut command = Command::new("sh");
                        command.args(["-c", "exit 0"]);
                        let mut child = ManagedChild::spawn_with_cleanup(
                            &mut command,
                            false,
                            vec![socket.defer_cleanup()],
                        )
                        .unwrap();
                        child.wait().await.unwrap();
                        Some(child)
                    } else {
                        None
                    };
                    drop(listener);
                    std::fs::remove_file(&path).unwrap();
                    std::fs::write(&path, b"mock-unrelated-file").unwrap();
                    drop(child);
                    drop(socket);
                })
                .await;
            assert!(
                context
                    .children
                    .close_and_wait(Duration::from_secs(2))
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"mock-unrelated-file");
        }
    }

    fn parse_config(section: &str) -> Result<Arc<TailscaleConfig>> {
        let profile = parse_str(
            &format!(
                "[Proxy]\nReference = tailscale, section-name=reference\n\n[Tailscale reference]\n{section}\n"
            ),
            &ParseOptions::default(),
        )?;
        config_from_profile(&profile, "reference")
    }

    #[test]
    fn parses_headless_tailscale_section_without_exposing_auth_key() {
        let config = parse_config(
            "auth-key = mock-auth-key\ncontrol-url = https://control.example.test\nhostname = Spike-Node\nderp-only = true\nexit-node = none\nidle-keepalive = 30\nprefer-ipv6 = true\ndns-server = 100.64.0.53, [fd7a:115c:a1e0::53]:5353\nmtu = 1280",
        )
        .unwrap();
        assert_eq!(config.hostname.as_deref(), Some("spike-node"));
        assert!(config.derp_only);
        assert_eq!(config.exit_node, ExitNodeSelector::None);
        assert_eq!(config.idle_keepalive, Some(Duration::from_secs(30)));
        assert!(config.prefer_ipv6);
        assert_eq!(config.dns_servers.len(), 2);
        assert!(!format!("{config:?}").contains("mock-auth-key"));
    }

    #[test]
    fn peer_access_is_denied_unless_allowed_or_implied() {
        let closed = parse_config("auth-key = mock-auth-key").unwrap();
        assert!(!closed.peer_access());
        assert_eq!(
            peer_access_args(&closed, &RegistrationPurpose::Runtime),
            [
                "--shields-up=true",
                "--advertise-exit-node=false",
                "--advertise-routes="
            ]
        );

        let open = parse_config("auth-key = mock-auth-key\nallow-peer-access = true").unwrap();
        let legacy = parse_config("auth-key = mock-auth-key\naccept-incoming = true").unwrap();
        assert!(open.peer_access() && legacy.peer_access());
        assert_eq!(open.config_digest, legacy.config_digest);
        assert_ne!(open.config_digest, closed.config_digest);
        assert_eq!(
            peer_access_args(&open, &RegistrationPurpose::Runtime)[0],
            "--shields-up=false"
        );
        assert_eq!(
            peer_access_args(&open, &RegistrationPurpose::Authorization)[0],
            "--shields-up=true"
        );
        let duplicate = parse_config(
            "auth-key = mock-auth-key\naccept-incoming = true\nallow-peer-access = false",
        )
        .unwrap_err()
        .to_string();
        assert!(duplicate.contains("duplicate"));

        let routes = parse_config(
            "auth-key = mock-auth-key\nadvertise-exit-node = true\nadvertise-routes = 192.0.2.0/24, 2001:db8::/32, 192.0.2.0/24",
        )
        .unwrap();
        assert!(routes.peer_access() && !routes.allow_peer_access);
        assert_eq!(
            peer_access_args(&routes, &RegistrationPurpose::Runtime),
            [
                "--shields-up=false",
                "--advertise-exit-node=true",
                "--advertise-routes=192.0.2.0/24,2001:db8::/32"
            ]
        );
        assert_eq!(
            peer_access_args(&routes, &RegistrationPurpose::Authorization),
            [
                "--shields-up=true",
                "--advertise-exit-node=false",
                "--advertise-routes="
            ]
        );
        let subnet =
            parse_config("auth-key = mock-auth-key\nadvertise-routes = 198.51.100.0/24").unwrap();
        assert!(subnet.peer_access());

        for (value, expected) in [
            ("192.0.2.1/24", "host bits"),
            ("2001:db8::1/32", "host bits"),
            ("0.0.0.0/0", "default route"),
            ("::/0", "default route"),
            ("192.0.2.0", "CIDR"),
            ("192.0.2.0/33", "invalid"),
            ("", "must not be empty"),
        ] {
            let error = parse_config(&format!(
                "auth-key = mock-auth-key\nadvertise-routes = {value}"
            ))
            .unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "{value}: {error:#}"
            );
        }
    }

    #[test]
    fn peer_access_fields_keep_existing_digests_when_unset() {
        let plain = parse_config("auth-key = mock-auth-key").unwrap();
        let explicit = parse_config(
            "auth-key = mock-auth-key\nallow-peer-access = false\nadvertise-exit-node = false",
        )
        .unwrap();
        assert_eq!(plain.config_digest, explicit.config_digest);
        assert_eq!(plain.history_fingerprint(), explicit.history_fingerprint());
        let open = parse_config("auth-key = mock-auth-key\nallow-peer-access = true").unwrap();
        assert_ne!(plain.history_fingerprint(), open.history_fingerprint());
    }

    #[test]
    fn login_methods_are_exclusive_and_required() {
        let both = parse_config("auth-key = mock-auth-key\ninteractive-login = true")
            .unwrap_err()
            .to_string();
        assert!(both.contains("mutually exclusive"));
        let neither = parse_config("hostname = spike-node")
            .unwrap_err()
            .to_string();
        assert!(neither.contains("requires auth-key"));
    }

    #[test]
    fn control_url_diagnostics_preserve_runtime_value_without_echoing_private_parts() {
        let url = "https://control.example.test/mock-secret-path?token=mock-secret-query";
        let config =
            parse_config(&format!("interactive-login = true\ncontrol-url = {url}")).unwrap();
        assert_eq!(config.control_url, url);
        let debug = format!("{config:?}");
        assert!(debug.contains("control.example.test"));
        assert!(!debug.contains("mock-secret"));
        let error =
            validate_control_url("https://control.example.test/mock-secret invalid").unwrap_err();
        assert!(!format!("{error:#}").contains("mock-secret"));
    }

    #[tokio::test]
    async fn malformed_policy_proxy_targets_do_not_echo_login_material() {
        for request in [
            "GET http://[mock-secret HTTP/1.1\r\n\r\n",
            "CONNECT [mock-secret HTTP/1.1\r\n\r\n",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let fail_dial: UnderlyingDial =
                Arc::new(|_, _| Box::pin(async { bail!("mock malformed request must not dial") }));
            let error = serve_policy_proxy_connection(
                server,
                Arc::clone(&fail_dial),
                fail_dial,
                "control.example.test",
            )
            .await
            .err()
            .unwrap();
            assert!(format!("{error:#}").contains("invalid Tailscale"));
            assert!(!format!("{error:#}").contains("mock-secret"));
        }
    }

    #[test]
    fn parses_listener_address_from_official_daemon_log() {
        let address =
            parse_socks_listener("2026/08/10 00:00:00 SOCKS5 listening on 127.0.0.1:43123")
                .unwrap();
        assert_eq!(address, "127.0.0.1:43123".parse().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn falls_back_to_a_private_short_runtime_socket_path() {
        let long_directory = std::env::temp_dir().join("x".repeat(120));
        let socket = allocate_socket_path(&long_directory, "0123456789ab").unwrap();
        let fallback_directory = socket
            .fallback_directory
            .as_ref()
            .expect("long path must use a fallback")
            .clone();

        assert_eq!(socket.path, fallback_directory.join("daemon.sock"));
        assert!(socket.path.as_os_str().as_encoded_bytes().len() < 104);
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::metadata(&fallback_directory)
            .unwrap()
            .permissions();
        assert_eq!(permissions.mode() & 0o777, 0o700);

        drop(socket);
        assert!(!fallback_directory.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_daemons_listen_on_unique_named_pipes() {
        let directory = std::env::temp_dir().join("x".repeat(240));
        let first = allocate_socket_path(&directory, "0123456789ab").unwrap();
        let second = allocate_socket_path(&directory, "0123456789ab").unwrap();
        let name = first.path.to_str().unwrap();
        assert!(name.starts_with(r"\\.\pipe\spike-ts-"));
        assert!(name.contains("-0123456789ab-"));
        assert!(name.len() < 256);
        assert_ne!(first.path, second.path);
        assert!(!directory.exists());
    }

    #[test]
    fn automatic_exit_node_requires_exactly_one_online_candidate() {
        let one = serde_json::json!({
            "Peer": {
                "nodekey:one": {
                    "Online": true,
                    "ExitNodeOption": true,
                    "TailscaleIPs": ["100.64.0.9"]
                },
                "nodekey:offline": {
                    "Online": false,
                    "ExitNodeOption": true,
                    "TailscaleIPs": ["100.64.0.10"]
                }
            }
        });
        assert_eq!(automatic_exit_node(&one).unwrap(), "100.64.0.9");
        assert!(automatic_exit_node(&serde_json::json!({"Peer": {}})).is_err());
        let ambiguous = serde_json::json!({
            "Peer": {
                "nodekey:one": {
                    "Online": true,
                    "ExitNodeOption": true,
                    "TailscaleIPs": ["100.64.0.9"]
                },
                "nodekey:two": {
                    "Online": true,
                    "ExitNodeOption": true,
                    "TailscaleIPs": ["100.64.0.10"]
                }
            }
        });
        assert!(automatic_exit_node(&ambiguous).is_err());
    }

    #[test]
    fn native_probe_is_only_used_without_an_exit_node() {
        assert!(
            parse_config("auth-key = mock-auth-key")
                .unwrap()
                .uses_native_probe()
        );
        assert!(
            !parse_config("auth-key = mock-auth-key\nexit-node = auto")
                .unwrap()
                .uses_native_probe()
        );
        assert!(
            !parse_config("auth-key = mock-auth-key\nexit-node = peer.example.test")
                .unwrap()
                .uses_native_probe()
        );
    }

    #[test]
    fn native_probe_prefers_direct_active_peers_and_requested_family() {
        let status = serde_json::json!({
            "Peer": {
                "nodekey:relay": {
                    "Online": true,
                    "Active": true,
                    "Relay": "mock",
                    "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"]
                },
                "nodekey:direct-idle": {
                    "Online": true,
                    "CurAddr": "203.0.113.9:41641",
                    "TailscaleIPs": ["100.64.0.10"]
                },
                "nodekey:direct-active": {
                    "Online": true,
                    "Active": true,
                    "CurAddr": "203.0.113.10:41641",
                    "TailscaleIPs": ["100.64.0.11", "fd7a:115c:a1e0::11"]
                },
                "nodekey:offline": {
                    "Online": false,
                    "TailscaleIPs": ["100.64.0.12"]
                }
            }
        });
        assert_eq!(
            native_probe_targets(&status, false),
            ["100.64.0.11", "100.64.0.10", "100.64.0.9"]
        );
        assert_eq!(native_probe_targets(&status, true)[0], "fd7a:115c:a1e0::11");
    }

    #[test]
    fn runtime_status_exposes_paths_without_identity_material() {
        let config = parse_config(
            "auth-key = mock-auth-key\ncontrol-url = https://control.example.test/path?token=mock-secret\nhostname = spike-node\nexit-node = auto",
        )
        .unwrap();
        let mut report = configured_runtime_status(&config, true);
        populate_runtime_status(
            &mut report,
            &serde_json::json!({
                "BackendState": "Running",
                "TailscaleIPs": ["100.64.0.1"],
                "Self": {
                    "HostName": "spike-node",
                    "DNSName": "spike-node.example-tailnet.ts.net.",
                    "Relay": "mock-relay"
                },
                "CurrentTailnet": { "MagicDNSSuffix": "example-tailnet.ts.net" },
                "ExitNodeStatus": { "TailscaleIPs": ["100.64.0.9"] },
                "Health": ["mock warning"],
                "Peer": {
                    "nodekey:private-material": {
                        "DNSName": "direct.example-tailnet.ts.net.",
                        "TailscaleIPs": ["100.64.0.10"],
                        "Online": true,
                        "Active": true,
                        "CurAddr": "203.0.113.10:41641",
                        "ExitNodeOption": true
                    },
                    "nodekey:also-private": {
                        "HostName": "relay-peer",
                        "TailscaleIPs": ["100.64.0.11"],
                        "Online": true,
                        "Relay": "mock-relay"
                    }
                }
            }),
        );
        assert_eq!(report.state, "ready");
        assert_eq!(report.control_host, "control.example.test");
        assert_eq!(report.transport, "derp_only");
        assert_eq!(report.selected_exit_node.as_deref(), Some("100.64.0.9"));
        assert_eq!(report.health_issues, 1);
        assert_eq!(report.peers[0].path, "direct");
        assert_eq!(report.peers[1].path, "relay");
        let debug = format!("{report:?}");
        assert!(!debug.contains("mock-auth-key"));
        assert!(!debug.contains("mock-secret"));
        assert!(!debug.contains("nodekey:"));
    }

    #[test]
    fn runtime_status_cache_expires_and_stays_bounded() {
        let mut cache = RuntimeStatusCache::default();
        let now = Instant::now();
        let config = parse_config("auth-key = mock-auth-key").unwrap();
        let status = configured_runtime_status(&config, false);
        let key = |session| RuntimeStatusCacheKey {
            session,
            scope: format!("scope-{session}"),
            config_digest: config.config_digest,
        };

        cache.insert(key(0), status.clone(), now);
        assert_eq!(cache.get(&key(0), now), Some(status.clone()));
        assert_eq!(cache.get(&key(0), now + RUNTIME_STATUS_CACHE_TTL), None);

        for session in 0..=MAX_RUNTIME_STATUS_CACHE_ENTRIES {
            cache.insert(key(session), status.clone(), now);
        }
        assert_eq!(cache.entries.len(), MAX_RUNTIME_STATUS_CACHE_ENTRIES);
        assert!(
            cache
                .entries
                .contains_key(&key(MAX_RUNTIME_STATUS_CACHE_ENTRIES))
        );
    }

    #[test]
    fn parses_official_ping_latency_units() {
        assert_eq!(
            parse_ping_latency_ms("pong from peer (100.64.0.9) via DERP(mock) in 1.023s\n")
                .unwrap(),
            1023
        );
        assert_eq!(
            parse_ping_latency_ms("pong from peer (100.64.0.9) via 203.0.113.9:41641 in 88.2ms\n")
                .unwrap(),
            89
        );
        assert!(parse_ping_latency_ms("no reply\n").is_err());
    }

    #[test]
    fn split_dns_routes_are_normalized_bounded_and_matched_by_longest_suffix() {
        let value = serde_json::json!({
            "SplitDNSRoutes": {
                "Corp.Example.Test.": [{"Addr": "100.64.0.53"}, {"Addr": "100.64.0.53"}],
                "lab.corp.example.test": [{"Addr": "[2001:db8::53]:5353"}],
                "suppressed.example.test": [],
                "doh.example.test": [{"Addr": "https://dns.example.test/dns-query"}],
                "": [{"Addr": "192.0.2.53"}]
            }
        });
        let routes = split_dns_routes_from_status(&value);
        assert_eq!(
            routes,
            vec![
                SplitDnsRoute {
                    domain: "corp.example.test".into(),
                    resolvers: vec!["100.64.0.53".into()],
                },
                SplitDnsRoute {
                    domain: "doh.example.test".into(),
                    resolvers: vec!["https://dns.example.test/dns-query".into()],
                },
                SplitDnsRoute {
                    domain: "lab.corp.example.test".into(),
                    resolvers: vec!["[2001:db8::53]:5353".into()],
                },
            ]
        );
        assert!(split_dns_routes_from_status(&serde_json::json!({})).is_empty());
        assert_eq!(
            split_dns_route_for(&routes, "host.lab.corp.example.test").map(|r| r.domain.as_str()),
            Some("lab.corp.example.test")
        );
        assert_eq!(
            split_dns_route_for(&routes, "corp.example.test").map(|r| r.domain.as_str()),
            Some("corp.example.test")
        );
        assert!(split_dns_route_for(&routes, "notcorp.example.test").is_none());
        assert_eq!(
            routes[0].socket_resolvers(),
            vec!["100.64.0.53:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            routes[2].socket_resolvers(),
            vec!["[2001:db8::53]:5353".parse::<SocketAddr>().unwrap()]
        );
        assert!(routes[1].socket_resolvers().is_empty());
        let many = serde_json::Value::Object(
            (0..MAX_SPLIT_DNS_ROUTES + 5)
                .map(|index| {
                    (
                        format!("d{index}.example.test"),
                        serde_json::json!([{"Addr": "192.0.2.53"}]),
                    )
                })
                .collect(),
        );
        assert_eq!(
            split_dns_routes_from_status(&serde_json::json!({"SplitDNSRoutes": many})).len(),
            MAX_SPLIT_DNS_ROUTES
        );
    }

    #[test]
    fn extracts_only_magic_dns_suffix_and_visible_peer_addresses() {
        let status = serde_json::json!({
            "CurrentTailnet": { "MagicDNSSuffix": "Example-Tailnet.TS.NET." },
            "Peer": {
                "nodekey:one": {
                    "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"],
                    "PrimaryRoutes": ["10.20.0.0/16", "0.0.0.0/0"]
                },
                "nodekey:bad": { "TailscaleIPs": ["not-an-ip"] }
            }
        });
        let routes = dynamic_routes_from_status(&status);
        assert_eq!(routes.domain_suffixes, ["example-tailnet.ts.net"]);
        assert_eq!(routes.addresses.len(), 2);
        assert!(routes.addresses.contains(&"100.64.0.9".parse().unwrap()));
        assert!(
            routes
                .addresses
                .contains(&"fd7a:115c:a1e0::9".parse().unwrap())
        );
    }

    #[test]
    fn extracts_magic_dns_records_and_honors_family_preference() {
        let status = serde_json::json!({
            "Self": {
                "DNSName": "client.tailnet.example.test.",
                "TailscaleIPs": ["100.64.0.1"]
            },
            "Peer": {
                "nodekey:one": {
                    "DNSName": "peer.tailnet.example.test.",
                    "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"]
                }
            }
        });
        let records = magic_dns_from_status(&status);
        let addresses = records.hosts.get("peer.tailnet.example.test").unwrap();
        assert_eq!(order_addresses(addresses.clone(), false)[0], "100.64.0.9");
        assert_eq!(
            order_addresses(addresses.clone(), true)[0],
            "fd7a:115c:a1e0::9"
        );
        assert_eq!(
            records.self_addresses,
            ["100.64.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn live_sessions_report_their_own_tailnet_addresses() {
        let own: IpAddr = "100.64.0.77".parse().unwrap();
        assert!(!is_session_self_address(own));
        let records = Arc::new(RwLock::new(magic_dns_from_status(&serde_json::json!({
            "TailscaleIPs": ["100.64.0.77", "fd7a:115c:a1e0::77"]
        }))));
        register_session_records(&records);
        assert!(is_session_self_address(own));
        assert!(is_session_self_address(
            "fd7a:115c:a1e0::77".parse().unwrap()
        ));
        assert!(!is_session_self_address("100.64.0.78".parse().unwrap()));
        drop(records);
        assert!(!is_session_self_address(own));
    }

    #[test]
    fn parses_dns_answers_and_socks5_udp_frames() {
        let id = 0x1234;
        let query = build_dns_query(id, "service.example.test", 1).unwrap();
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[100, 64, 0, 9]);
        let parsed = parse_dns_response(&response, id, 1).unwrap();
        assert_eq!(parsed.addresses, ["100.64.0.9".parse::<IpAddr>().unwrap()]);
        assert!(!parsed.truncated);

        let destination: SocketAddr = "100.64.0.53:53".parse().unwrap();
        let packet = encode_socks5_udp(destination, &query);
        let (decoded, payload) = parse_socks5_udp(&packet).unwrap();
        assert_eq!(decoded, destination);
        assert_eq!(payload, query);
    }

    #[tokio::test]
    async fn policy_http_proxy_separates_control_and_derp_dials() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let control = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let control_address = control.local_addr().unwrap();
        let derp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let derp_address = derp.local_addr().unwrap();
        let control_task = tokio::spawn(echo_once(control));
        let derp_task = tokio::spawn(echo_once(derp));
        let derp_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&derp_calls);
        let expected = Arc::clone(&context);
        let derp_dial: UnderlyingDial = Arc::new(move |_host, _port| {
            assert!(Arc::ptr_eq(
                &crate::runtime::dns::ConnectorDnsContext::current().unwrap(),
                &expected,
            ));
            calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                Ok(AnyStream::new(
                    TcpStream::connect(derp_address)
                        .await
                        .context("connect test DERP")?,
                ))
            })
        });
        let control_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&control_calls);
        let expected = Arc::clone(&context);
        let control_dial: UnderlyingDial = Arc::new(move |_host, _port| {
            assert!(Arc::ptr_eq(
                &crate::runtime::dns::ConnectorDnsContext::current().unwrap(),
                &expected,
            ));
            calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                Ok(AnyStream::new(
                    TcpStream::connect(control_address)
                        .await
                        .context("connect test control plane")?,
                ))
            })
        });
        let proxy = context
            .scope(PolicyHttpProxy::start(
                derp_dial,
                control_dial,
                "control.example.test".to_string(),
            ))
            .await
            .unwrap();
        assert!(crate::runtime::dns::ConnectorDnsContext::current().is_none());

        assert_proxy_echo(proxy.address, "control.example.test:443", b"control-routed").await;
        assert_eq!(control_calls.load(Ordering::Acquire), 1);
        assert_eq!(derp_calls.load(Ordering::Acquire), 0);
        assert_proxy_echo(proxy.address, "derp.example.test:443", b"derp-underlying").await;
        assert_eq!(control_calls.load(Ordering::Acquire), 1);
        assert_eq!(derp_calls.load(Ordering::Acquire), 1);
        control_task.await.unwrap();
        derp_task.await.unwrap();
    }

    #[tokio::test]
    async fn policy_http_proxy_rebinds_only_routed_dials() {
        let listener = || async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            (address, tokio::spawn(echo_once(listener)))
        };
        let counted = |address: SocketAddr, calls: &Arc<AtomicUsize>| -> UnderlyingDial {
            let calls = Arc::clone(calls);
            Arc::new(move |_host, _port| {
                calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(async move { Ok(AnyStream::new(TcpStream::connect(address).await?)) })
            })
        };
        let (direct_address, direct_task) = listener().await;
        let (first_address, first_task) = listener().await;
        let (second_address, second_task) = listener().await;
        let direct_calls = Arc::new(AtomicUsize::new(0));
        let first_calls = Arc::new(AtomicUsize::new(0));
        let second_calls = Arc::new(AtomicUsize::new(0));
        let proxy = PolicyHttpProxy::for_transport(
            PolicyTransportDials {
                derp: Some(counted(first_address, &first_calls)),
                control: None,
            },
            counted(direct_address, &direct_calls),
            "control.example.test".to_string(),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        let derp_only = PolicyTransportDials {
            derp: Some(counted(second_address, &second_calls)),
            control: None,
        };
        assert!(proxy.accepts(&derp_only));
        assert!(!proxy.accepts(&PolicyTransportDials {
            derp: Some(counted(second_address, &second_calls)),
            control: Some(counted(second_address, &second_calls)),
        }));
        assert!(!proxy.accepts(&PolicyTransportDials {
            derp: None,
            control: None,
        }));
        assert_proxy_echo(proxy.address, "derp.example.test:443", b"before").await;
        proxy.rebind(derp_only);
        assert_proxy_echo(proxy.address, "derp.example.test:443", b"after").await;
        assert_proxy_echo(proxy.address, "control.example.test:443", b"direct").await;
        assert_eq!(first_calls.load(Ordering::Acquire), 1);
        assert_eq!(second_calls.load(Ordering::Acquire), 1);
        assert_eq!(direct_calls.load(Ordering::Acquire), 1);
        for task in [direct_task, first_task, second_task] {
            task.await.unwrap();
        }
        assert!(
            PolicyHttpProxy::for_transport(
                PolicyTransportDials {
                    derp: None,
                    control: None,
                },
                counted(direct_address, &direct_calls),
                "control.example.test".to_string(),
                false,
            )
            .await
            .unwrap()
            .is_none()
        );

        // A bound policy sends both kinds through its interface-bound direct dial.
        let (derp_address, derp_task) = listener().await;
        let (control_address, control_task) = listener().await;
        let bound_calls = Arc::new(AtomicUsize::new(0));
        let addresses = [derp_address, control_address];
        let bound_dial: UnderlyingDial = {
            let calls = Arc::clone(&bound_calls);
            Arc::new(move |_host, _port| {
                let address = addresses[calls.fetch_add(1, Ordering::AcqRel)];
                Box::pin(async move { Ok(AnyStream::new(TcpStream::connect(address).await?)) })
            })
        };
        let bound = PolicyHttpProxy::for_transport(
            PolicyTransportDials {
                derp: None,
                control: None,
            },
            bound_dial,
            "control.example.test".to_string(),
            true,
        )
        .await
        .unwrap()
        .expect("a bound policy routes through the proxy");
        assert!(bound.accepts(&PolicyTransportDials {
            derp: None,
            control: None,
        }));
        assert_proxy_echo(bound.address, "derp.example.test:443", b"bound-derp").await;
        assert_proxy_echo(bound.address, "control.example.test:443", b"bound-control").await;
        assert_eq!(bound_calls.load(Ordering::Acquire), 2);
        for task in [derp_task, control_task] {
            task.await.unwrap();
        }
    }

    #[test]
    fn dynamic_route_sink_moves_published_routes_to_a_new_router() {
        use crate::runtime::router::{DynamicPolicyRoutes, RequestMeta, Router};
        let router = || {
            let profile = crate::profile::parse_str(
                "[Rule]\nFINAL,REJECT\n",
                &crate::profile::ParseOptions::default(),
            )
            .unwrap();
            Arc::new(Router::from_profile(&profile, PathBuf::from(".")))
        };
        let peer = RequestMeta {
            host: "peer.tailnet.example.test".into(),
            port: 443,
            ..Default::default()
        };
        let previous = router();
        let current = router();
        let previous_target: Arc<dyn crate::runtime::network::DynamicRouteTarget> =
            previous.clone();
        let sink = DynamicRouteSink::new(Arc::downgrade(&previous_target), "Tailnet");
        assert!(sink.replace(DynamicPolicyRoutes {
            domain_suffixes: vec!["tailnet.example.test".into()],
            addresses: vec!["100.64.0.9".parse().unwrap()],
        }));
        assert_eq!(current.match_policy(&peer), "REJECT");

        let current_target: Arc<dyn crate::runtime::network::DynamicRouteTarget> = current.clone();
        sink.retarget(Arc::downgrade(&current_target));
        assert_eq!(current.match_policy(&peer), "Tailnet");
        assert_eq!(previous.match_policy(&peer), "Tailnet");
        drop(sink);
        assert_eq!(current.match_policy(&peer), "REJECT");
    }

    async fn echo_once(listener: TcpListener) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut payload = [0_u8; 64];
        let length = stream.read(&mut payload).await.unwrap();
        stream.write_all(&payload[..length]).await.unwrap();
    }

    async fn assert_proxy_echo(proxy: SocketAddr, authority: &str, payload: &[u8]) {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream
            .write_all(
                format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(stream.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        stream.write_all(payload).await.unwrap();
        let mut echoed = vec![0_u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
    }
}
