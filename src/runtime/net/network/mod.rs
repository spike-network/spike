//! Best-effort, cached network identity used by SUBNET rules and groups.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

mod outlet;
pub use outlet::NetworkUnavailable;

#[cfg(target_os = "macos")]
pub(crate) mod macos_route;
pub(crate) mod tun_packet;
#[cfg(any(windows, test))]
pub(crate) mod windows;

/// Alias of the adapter the Windows service creates. It is never a physical
/// outlet, even when a stale route still points at it.
pub const WINDOWS_TUN_ADAPTER: &str = "Spike";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DynamicPolicyRoutes {
    pub domain_suffixes: Vec<String>,
    /// Names matched exactly, without their subdomains.
    pub domains: Vec<String>,
    pub addresses: Vec<IpAddr>,
}

pub(crate) trait DynamicRouteTarget: std::fmt::Debug + Send + Sync {
    fn replace_dynamic_policy_routes(&self, policy: &str, owner: u64, routes: DynamicPolicyRoutes);
    fn clear_dynamic_policy_routes(&self, policy: &str, owner: u64);
}

/// Classify a UDP flow from its first application datagram. Unknown and
/// ambiguous payloads stay UDP; callers keep the result for the flow lifetime.
pub(crate) fn classify_udp_protocol(payload: &[u8], destination_port: u16) -> &'static str {
    if is_stun_message(payload) {
        "STUN"
    } else if is_quic_packet(payload, destination_port) {
        "QUIC"
    } else {
        "UDP"
    }
}

fn is_stun_message(payload: &[u8]) -> bool {
    if payload.len() < 20 || payload[0] & 0b1100_0000 != 0 {
        return false;
    }
    let declared = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    declared.is_multiple_of(4)
        && declared.checked_add(20) == Some(payload.len())
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

fn is_quic_packet(payload: &[u8], destination_port: u16) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    if first & 0x40 == 0 {
        return false;
    }
    if first & 0x80 != 0 {
        if payload.len() < 7 {
            return false;
        }
        let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let dcid_len = usize::from(payload[5]);
        let scid_len_offset = match 6usize.checked_add(dcid_len) {
            Some(offset) if offset < payload.len() => offset,
            _ => return false,
        };
        let scid_len = usize::from(payload[scid_len_offset]);
        version != 0
            && scid_len_offset
                .checked_add(1 + scid_len)
                .is_some_and(|header_len| header_len <= payload.len())
    } else {
        // A short header has no self-describing connection-ID length. Limit
        // heuristic classification to the standard HTTPS/HTTP3 port.
        destination_port == 443 && payload.len() >= 2
    }
}

const CACHE_TTL: Duration = Duration::from_secs(5);

/// Advanced across host sleep and wake so transports opened before the sleep
/// are retired instead of reused.
#[cfg(any(target_os = "macos", windows))]
static TRANSPORT_WAKE_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn transport_wake_epoch() -> u64 {
    #[cfg(any(target_os = "macos", windows))]
    {
        TRANSPORT_WAKE_EPOCH.load(std::sync::atomic::Ordering::Acquire)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        0
    }
}

/// Retire every transport tagged with the current epoch, returning that epoch.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn retire_transport_wake_epoch() -> u64 {
    TRANSPORT_WAKE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
}

pub(crate) use crate::profile::{
    SubnetExpression as NetworkExpression, SubnetNetwork as NetworkSnapshot,
    SubnetNetworkType as NetworkType,
};

#[derive(Default)]
struct NetworkCache {
    entry: Option<(Instant, NetworkSnapshot)>,
    refreshing: bool,
    /// Bumped by `invalidate`, so a capture that started before a network
    /// change is never stored as current.
    generation: u64,
}

static NETWORK_CACHE: OnceLock<Mutex<NetworkCache>> = OnceLock::new();

pub(crate) struct NetworkDiagnosticSnapshot {
    pub(crate) interfaces: Vec<String>,
    pub(crate) addresses: Vec<String>,
    pub(crate) network_type: Option<String>,
    pub(crate) ssid: Option<String>,
    pub(crate) routers: Vec<IpAddr>,
}

pub(crate) fn diagnostic_snapshot() -> NetworkDiagnosticSnapshot {
    let snapshot = current();
    let (routers, interface) = default_routes();
    let interfaces: Vec<_> = interface.into_iter().collect();
    let addresses = if_addrs::get_if_addrs()
        .ok()
        .into_iter()
        .flatten()
        .filter(|address| interfaces.contains(&address.name))
        .map(|address| address.ip())
        .filter(|address| !address.is_loopback() && !address.is_unspecified())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|address| address.to_string())
        .collect();
    NetworkDiagnosticSnapshot {
        interfaces,
        addresses,
        network_type: snapshot.network_type.map(|kind| match kind {
            NetworkType::Wifi => "wifi".into(),
            NetworkType::Wired => "wired".into(),
            NetworkType::Cellular => "cellular".into(),
        }),
        ssid: snapshot.ssid,
        routers: if routers.is_empty() {
            snapshot.routers
        } else {
            routers
        },
    }
}

#[cfg(windows)]
pub(crate) async fn ping_v4_router(router: Ipv4Addr) -> Result<u64, String> {
    let ping = tokio::task::spawn_blocking(move || windows::ping_v4(router, 1000));
    tokio::time::timeout(Duration::from_secs(3), ping)
        .await
        .map_err(|_| "router ping timed out".to_owned())?
        .map_err(|error| format!("run router ping: {error}"))?
}

#[cfg(not(windows))]
pub(crate) async fn ping_v4_router(router: Ipv4Addr) -> Result<u64, String> {
    #[cfg(target_os = "macos")]
    let (ping, wait) = ("/sbin/ping", "1000");
    #[cfg(not(target_os = "macos"))]
    let (ping, wait) = (
        ["/usr/bin/ping", "/bin/ping"]
            .into_iter()
            .find(|path| std::path::Path::new(path).is_file())
            .unwrap_or("/usr/bin/ping"),
        "1",
    );

    let mut command = tokio::process::Command::new(ping);
    command
        .args(["-n", "-c", "1", "-W", wait, &router.to_string()])
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(3), command.output())
        .await
        .map_err(|_| "router ping timed out".to_owned())?
        .map_err(|error| format!("run router ping: {error}"))?;
    if !output.status.success() {
        return Err(format!("router ping failed ({})", output.status));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ping_milliseconds(&stdout).ok_or_else(|| "router ping returned no RTT".to_owned())
}

pub(crate) fn v4_default_router() -> anyhow::Result<Ipv4Addr> {
    #[cfg(target_os = "macos")]
    {
        let physical = default_route_interface()?;
        let (gateway, interface) = macos_scoped_default_route("-inet", &physical)?;
        anyhow::ensure!(
            interface == physical && !interface.starts_with("utun"),
            "IPv4 default route resolved to unexpected interface `{interface}`"
        );
        match gateway {
            Some(IpAddr::V4(router)) => Ok(router),
            _ => anyhow::bail!("no IPv4 default router was detected"),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        default_routes()
            .0
            .into_iter()
            .find_map(|address| match address {
                IpAddr::V4(router) => Some(router),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| anyhow::anyhow!("no IPv4 default router was detected"))
    }
}

#[cfg(any(not(windows), test))]
fn parse_ping_milliseconds(output: &str) -> Option<u64> {
    output
        .split_whitespace()
        .find_map(|word| word.strip_prefix("time="))
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| value.round() as u64)
}

/// Counts network changes and system wakes. A kept-alive upstream connection
/// opened under an older generation may sit on a path that no longer
/// delivers, so it takes no new request.
pub(crate) static PATH_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn path_generation() -> u64 {
    PATH_GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn note_path_change() {
    PATH_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

pub(crate) fn current() -> NetworkSnapshot {
    current_with(NETWORK_CACHE.get_or_init(Mutex::default), capture)
}

/// Captures run subprocesses, so they happen outside the lock. While one
/// caller refreshes an expired entry, the others keep the previous view
/// instead of blocking; with no entry at all, every caller captures.
fn current_with(
    cache: &Mutex<NetworkCache>,
    capture: impl FnOnce() -> NetworkSnapshot,
) -> NetworkSnapshot {
    let generation = {
        let mut state = lock_cache(cache);
        match &state.entry {
            Some((captured_at, snapshot)) if captured_at.elapsed() < CACHE_TTL => {
                return snapshot.clone();
            }
            Some((_, snapshot)) if state.refreshing => return snapshot.clone(),
            Some(_) => state.refreshing = true,
            None => {}
        }
        state.generation
    };
    let mut refresh = Refresh {
        cache,
        generation,
        snapshot: None,
    };
    let snapshot = capture();
    refresh.snapshot = Some(snapshot.clone());
    snapshot
}

/// Publishes the capture, or just clears `refreshing` if it panicked.
struct Refresh<'a> {
    cache: &'a Mutex<NetworkCache>,
    generation: u64,
    snapshot: Option<NetworkSnapshot>,
}

impl Drop for Refresh<'_> {
    fn drop(&mut self) {
        let mut state = lock_cache(self.cache);
        if state.generation != self.generation {
            return;
        }
        state.refreshing = false;
        if let Some(snapshot) = self.snapshot.take() {
            state.entry = Some((Instant::now(), snapshot));
        }
    }
}

fn lock_cache(cache: &Mutex<NetworkCache>) -> std::sync::MutexGuard<'_, NetworkCache> {
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn invalidate() {
    if let Some(cache) = NETWORK_CACHE.get() {
        invalidate_cache(cache);
    }
}

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
fn invalidate_cache(cache: &Mutex<NetworkCache>) {
    let mut state = lock_cache(cache);
    state.entry = None;
    state.refreshing = false;
    state.generation = state.generation.wrapping_add(1);
}

fn capture() -> NetworkSnapshot {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut ssid = env_value("SPIKE_SSID");
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut bssid = env_value("SPIKE_BSSID");
    let mccmnc = env_value("SPIKE_MCCMNC");
    let cellular_radio = env_value("SPIKE_CELLULAR_RADIO");
    let (routers, default_interface) = default_routes();
    #[cfg(windows)]
    if ssid.is_none()
        && bssid.is_none()
        && let Some(alias) = default_interface.as_deref()
    {
        (ssid, bssid) = windows::wifi_identity(alias);
    }
    let mut network_type = env_value("SPIKE_NETWORK_TYPE")
        .as_deref()
        .and_then(parse_network_type);
    if network_type.is_none() {
        network_type = if ssid.is_some() {
            Some(NetworkType::Wifi)
        } else {
            default_interface.as_deref().map(infer_network_type)
        };
    }
    NetworkSnapshot {
        ssid,
        bssid,
        routers,
        network_type,
        mccmnc,
        cellular_radio,
    }
}

/// `SPIKE_SSID` as given at launch, for per-request metadata. The runtime
/// never changes its own environment, so it is read once instead of on every
/// new connection.
pub(crate) fn launch_ssid() -> Option<String> {
    static SSID: OnceLock<Option<String>> = OnceLock::new();
    SSID.get_or_init(|| {
        std::env::var("SPIKE_SSID")
            .ok()
            .filter(|value| !value.is_empty())
    })
    .clone()
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_network_type(value: &str) -> Option<NetworkType> {
    match value.trim().to_ascii_uppercase().as_str() {
        "WIFI" => Some(NetworkType::Wifi),
        "WIRED" => Some(NetworkType::Wired),
        "CELLULAR" => Some(NetworkType::Cellular),
        _ => None,
    }
}

fn infer_network_type(interface: &str) -> NetworkType {
    let lower = interface.to_ascii_lowercase();
    if lower.starts_with("wwan")
        || lower.starts_with("rmnet")
        || lower.starts_with("ccmni")
        || lower.starts_with("pdp_ip")
    {
        return NetworkType::Cellular;
    }
    #[cfg(target_os = "macos")]
    if macos_wifi_interface(interface) {
        return NetworkType::Wifi;
    }
    #[cfg(windows)]
    if let Some(network_type) = windows::network_type(interface) {
        return network_type;
    }
    if std::path::Path::new("/sys/class/net")
        .join(interface)
        .join("wireless")
        .exists()
    {
        NetworkType::Wifi
    } else {
        NetworkType::Wired
    }
}

#[cfg(target_os = "macos")]
fn macos_wifi_interface(interface: &str) -> bool {
    static HARDWARE_PORTS: OnceLock<String> = OnceLock::new();
    if let Some(output) = HARDWARE_PORTS.get() {
        return parse_macos_wifi_interface(output, interface);
    }
    let output = std::process::Command::new("/usr/sbin/networksetup")
        .env("LC_ALL", "C")
        .arg("-listallhardwareports")
        .output();
    output.is_ok_and(|output| {
        if !output.status.success() {
            return false;
        }
        let output = String::from_utf8_lossy(&output.stdout).into_owned();
        let wifi = parse_macos_wifi_interface(&output, interface);
        let _ = HARDWARE_PORTS.set(output);
        wifi
    })
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_wifi_interface(output: &str, interface: &str) -> bool {
    let mut wifi_port = false;
    for line in output.lines().map(str::trim) {
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            wifi_port = matches!(port.trim(), "Wi-Fi" | "AirPort");
        } else if let Some(device) = line.strip_prefix("Device:")
            && wifi_port
            && device.trim() == interface
        {
            return true;
        }
    }
    false
}

/// Android forbids apps to read the route table and audits each attempt;
/// there the host tells the core the gateways through the network context.
fn route_table(path: &str) -> Option<String> {
    if cfg!(target_os = "android") {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn default_routes() -> (Vec<IpAddr>, Option<String>) {
    let mut candidates = Vec::new();
    if let Some(routes) = route_table("/proc/net/route") {
        for line in routes.lines().skip(1) {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 || fields[1] != "00000000" {
                continue;
            }
            let Ok(flags) = u16::from_str_radix(fields[3], 16) else {
                continue;
            };
            let Ok(gateway) = u32::from_str_radix(fields[2], 16) else {
                continue;
            };
            if flags & 1 == 0 || gateway == 0 {
                continue;
            }
            let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
            candidates.push((
                metric,
                fields[0].to_string(),
                IpAddr::V4(Ipv4Addr::from(gateway.to_le_bytes())),
            ));
        }
    }
    if let Some(routes) = route_table("/proc/net/ipv6_route") {
        for line in routes.lines() {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() < 10 || fields[0].bytes().any(|byte| byte != b'0') || fields[1] != "00"
            {
                continue;
            }
            let Ok(bytes) = decode_ipv6_hex(fields[4]) else {
                continue;
            };
            let gateway = Ipv6Addr::from(bytes);
            if gateway.is_unspecified() {
                continue;
            }
            let metric = u32::from_str_radix(fields[5], 16).unwrap_or(u32::MAX);
            candidates.push((metric, fields[9].to_string(), IpAddr::V6(gateway)));
        }
    }
    #[cfg(windows)]
    candidates.extend(windows::default_routes());
    #[cfg(target_os = "macos")]
    for (metric, family) in [(0, "-inet"), (1, "-inet6")] {
        if let Some((gateway, interface)) = macos_default_route(family)
            && let Some(gateway) = gateway
        {
            candidates.push((metric, interface, gateway));
        }
    }
    candidates.sort_by_key(|(metric, interface, _)| (*metric, interface.clone()));
    let interface = candidates
        .first()
        .map(|(_, interface, _)| interface.clone());
    let routers = candidates
        .into_iter()
        .map(|(_, _, router)| router)
        .collect();
    (routers, interface)
}

/// The physical outlet for an adapter-owned TUN. One outlet carries both
/// families, so IPv4 wins: IPv6 dials fall back to IPv4, not the reverse.
#[cfg(windows)]
pub(crate) fn default_route_interface() -> anyhow::Result<String> {
    outlet::windows_physical_outlet(
        windows::default_routes_checked(),
        WINDOWS_TUN_ADAPTER,
        windows::is_tunnel,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn default_route_interface() -> anyhow::Result<String> {
    outlet::macos_physical_outlet(
        |family, interface| match macos_route_query(family, interface) {
            Ok((_, interface)) => Ok(Some(interface)),
            Err(error) if error.is::<MissingDefaultRoute>() => Ok(None),
            Err(error) => Err(error),
        },
        macos_reachable_interfaces,
    )
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct MissingDefaultRoute;
#[cfg(target_os = "macos")]
impl std::fmt::Display for MissingDefaultRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("macOS default route is absent")
    }
}
#[cfg(target_os = "macos")]
impl std::error::Error for MissingDefaultRoute {}

#[cfg(target_os = "macos")]
fn macos_default_route(family: &str) -> Option<(Option<IpAddr>, String)> {
    macos_route_query(family, None).ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_scoped_default_route(
    family: &str,
    interface: &str,
) -> anyhow::Result<(Option<IpAddr>, String)> {
    anyhow::ensure!(
        matches!(family, "-inet" | "-inet6"),
        "invalid macOS route family"
    );
    anyhow::ensure!(
        !interface.is_empty()
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "invalid macOS route interface"
    );
    macos_route_query(family, Some(interface))
}

#[cfg(target_os = "macos")]
fn macos_route_query(
    family: &str,
    interface: Option<&str>,
) -> anyhow::Result<(Option<IpAddr>, String)> {
    use anyhow::{Context as _, ensure};

    let mut command = std::process::Command::new("/sbin/route");
    command.env("LC_ALL", "C").args(["-n", "get", family]);
    if let Some(interface) = interface {
        command.args(["-ifscope", interface]);
    }
    let output = command
        .arg("default")
        .output()
        .context("query macOS default route")?;
    if outlet::macos_route_missing(
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    ) {
        return Err(MissingDefaultRoute.into());
    }
    ensure!(
        output.status.success(),
        "query macOS default route failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let output = String::from_utf8(output.stdout).context("parse macOS default route output")?;
    let field = |name: &str| {
        output.lines().find_map(|line| {
            line.trim()
                .strip_prefix(name)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
    };
    let interface = field("interface:")
        .context("macOS default route has no interface")?
        .to_string();
    let gateway = field("gateway:").and_then(|value| {
        value
            .split('%')
            .next()
            .context("gateway value is empty")
            .ok()?
            .parse()
            .ok()
    });
    Ok((gateway, interface))
}

#[cfg(target_os = "macos")]
fn macos_reachable_interfaces() -> anyhow::Result<Vec<String>> {
    use anyhow::{Context as _, ensure};

    let output = std::process::Command::new("/usr/sbin/scutil")
        .env("LC_ALL", "C")
        .arg("--nwi")
        .output()
        .context("query macOS reachable interfaces")?;
    ensure!(
        output.status.success(),
        "query macOS reachable interfaces failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    outlet::reachable_interfaces(
        &String::from_utf8(output.stdout).context("parse macOS reachability output")?,
    )
}

fn decode_ipv6_hex(value: &str) -> Result<[u8; 16], ()> {
    if value.len() != 32 {
        return Err(());
    }
    let mut bytes = [0_u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatewayClientScope {
    Local,
    Forwarded,
}

impl GatewayClientScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Forwarded => "forwarded",
        }
    }
}

/// A process's name and executable path, as far as they are known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub name: Option<String>,
    pub path: Option<String>,
}

/// Per-request context for matching.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub in_port: Option<u16>,
    /// Uppercase protocol tag: TCP, UDP, HTTP, HTTPS, QUIC, …
    pub protocol: Option<String>,
    pub user_agent: Option<String>,
    /// Full URL for absolute-form HTTP (URL-REGEX).
    pub url: Option<String>,
    /// TLS SNI observed by an inbound that can inspect the ClientHello.
    pub tls_sni: Option<String>,
    /// HTTP Host header or HTTP/2+ `:authority`, without its port.
    pub http_host: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    /// Processes the flow's process works for, nearest first: the app
    /// responsible for it and the processes that launched it. Matched by
    /// `PROCESS-NAME,…,include-children`.
    pub process_origins: Vec<ProcessIdentity>,
    /// Linux cgroup path for locally captured transparent traffic.
    pub process_cgroup: Option<String>,
    /// Canonical uppercase colon-separated MAC for a same-L2 gateway client.
    pub source_mac: Option<String>,
    /// Stable gateway device name resolved from the effective MAC registry.
    pub source_device: Option<String>,
    /// True when DNS lookup was attempted and failed.
    pub dns_failed: bool,
    /// Optional Wi-Fi SSID (SUBNET,SSID:…); may come from env SPIKE_SSID.
    pub network_ssid: Option<String>,
    /// Optional per-request network snapshot. Normal inbounds use the cached
    /// host snapshot; tests and future gateway metadata sources can override it.
    pub network: Option<NetworkSnapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(ssid: &str) -> NetworkSnapshot {
        NetworkSnapshot {
            ssid: Some(ssid.into()),
            ..Default::default()
        }
    }

    #[test]
    fn expired_entry_is_served_while_another_caller_refreshes() {
        let cache = Mutex::new(NetworkCache::default());
        assert_eq!(
            current_with(&cache, || snapshot("first")),
            snapshot("first")
        );
        assert_eq!(current_with(&cache, || unreachable!()), snapshot("first"));

        // Age the stored capture past its lifetime.
        lock_cache(&cache).entry.as_mut().unwrap().0 -= CACHE_TTL + Duration::from_secs(1);
        let refreshed = current_with(&cache, || {
            // A concurrent caller neither waits nor captures again.
            assert_eq!(current_with(&cache, || unreachable!()), snapshot("first"));
            snapshot("second")
        });
        assert_eq!(refreshed, snapshot("second"));
        assert_eq!(current_with(&cache, || unreachable!()), snapshot("second"));
    }

    #[test]
    fn capture_started_before_invalidation_is_not_stored() {
        let cache = Mutex::new(NetworkCache::default());
        let stale = current_with(&cache, || {
            invalidate_cache(&cache);
            snapshot("old network")
        });
        assert_eq!(stale, snapshot("old network"));
        assert_eq!(
            current_with(&cache, || snapshot("new network")),
            snapshot("new network")
        );
    }

    #[test]
    fn panicking_refresh_does_not_leave_the_entry_stuck() {
        let cache = Mutex::new(NetworkCache::default());
        current_with(&cache, || snapshot("first"));
        // Age the stored capture past its lifetime.
        lock_cache(&cache).entry.as_mut().unwrap().0 -= CACHE_TTL + Duration::from_secs(1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            current_with(&cache, || panic!("capture failed"))
        }));
        assert!(result.is_err());
        assert!(!lock_cache(&cache).refreshing);
        assert_eq!(
            current_with(&cache, || snapshot("retry")),
            snapshot("retry")
        );
    }

    #[test]
    fn macos_hardware_ports_identify_wifi_by_device_name() {
        let output = "Hardware Port: Ethernet\nDevice: en3\n\n\
                      Hardware Port: Wi-Fi\nDevice: en0\n\n\
                      Hardware Port: Thunderbolt Bridge\nDevice: bridge0\n";
        assert!(parse_macos_wifi_interface(output, "en0"));
        assert!(!parse_macos_wifi_interface(output, "en3"));
        assert!(!parse_macos_wifi_interface(output, "bridge0"));
    }

    #[test]
    fn diagnostic_summary_contains_active_interface_addresses() {
        let summary = diagnostic_snapshot();
        let addresses = if_addrs::get_if_addrs().unwrap();
        for address in addresses {
            let ip = address.ip();
            if summary.interfaces.contains(&address.name)
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                assert!(summary.addresses.contains(&ip.to_string()));
            }
        }
    }

    #[test]
    fn parses_router_ping_rtt_without_treating_statistics_as_a_reply() {
        let output = "64 bytes from 10.0.0.1: icmp_seq=0 ttl=64 time=5.539 ms\n\
                      round-trip min/avg/max/stddev = 5.539/5.539/5.539/nan ms";
        assert_eq!(parse_ping_milliseconds(output), Some(6));
        assert_eq!(
            parse_ping_milliseconds("1 packets transmitted, 0 received"),
            None
        );
        assert_eq!(parse_ping_milliseconds("time=nan ms"), None);
    }

    #[test]
    fn subnet_expressions_preserve_documented_matching_rules() {
        let network = NetworkSnapshot {
            ssid: Some("Office-WiFi".into()),
            bssid: Some("AA:BB:CC:DD:EE:FF".into()),
            routers: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            network_type: Some(NetworkType::Wifi),
            mccmnc: Some("310260".into()),
            cellular_radio: Some("LTE".into()),
        };
        assert!(
            NetworkExpression::parse("SSID:Office-*")
                .unwrap()
                .matches(&network)
        );
        assert!(
            !NetworkExpression::parse("SSID:office-*")
                .unwrap()
                .matches(&network)
        );
        assert!(
            NetworkExpression::parse("BSSID:aa:bb:cc:*")
                .unwrap()
                .matches(&network)
        );
        assert!(
            NetworkExpression::parse("ROUTER:2001:db8::1")
                .unwrap()
                .matches(&network)
        );
        assert!(
            NetworkExpression::parse("TYPE:WIFI")
                .unwrap()
                .matches(&network)
        );
        assert!(
            !NetworkExpression::parse("MCCMNC:310260")
                .unwrap()
                .matches(&network)
        );
        assert!(
            NetworkExpression::parse("Office-*")
                .unwrap()
                .matches(&network)
        );
    }

    #[test]
    fn invalid_prefixed_expressions_fail_closed() {
        for expression in [
            "",
            "TYPE:SATELLITE",
            "ROUTER:not-an-ip",
            "MCCMNC:abc",
            "UNKNOWN:x",
        ] {
            assert!(
                NetworkExpression::parse(expression).is_err(),
                "accepted {expression}"
            );
        }
    }
}
