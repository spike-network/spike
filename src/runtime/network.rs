//! Best-effort, cached network identity used by SUBNET rules and groups.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkType {
    Wifi,
    Wired,
    Cellular,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NetworkSnapshot {
    pub(crate) ssid: Option<String>,
    pub(crate) bssid: Option<String>,
    pub(crate) routers: Vec<IpAddr>,
    pub(crate) network_type: Option<NetworkType>,
    pub(crate) mccmnc: Option<String>,
    pub(crate) cellular_radio: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetworkExpression {
    Ssid(String),
    Bssid(String),
    Router(IpAddr),
    Type(NetworkType),
    MccMnc(String),
    Bare(String),
}

impl NetworkExpression {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        if value.is_empty() {
            return Err("subnet expression is empty".into());
        }
        let (kind, argument) = value
            .split_once(':')
            .map_or(("", value), |(kind, argument)| {
                (kind.trim(), argument.trim())
            });
        match kind.to_ascii_uppercase().as_str() {
            "" => Ok(Self::Bare(argument.to_string())),
            "SSID" if !argument.is_empty() => Ok(Self::Ssid(argument.to_string())),
            "BSSID" if !argument.is_empty() => Ok(Self::Bssid(argument.to_string())),
            "ROUTER" => argument
                .parse::<IpAddr>()
                .map(Self::Router)
                .map_err(|_| format!("ROUTER expression `{value}` requires an IP address")),
            "TYPE" => match argument.to_ascii_uppercase().as_str() {
                "WIFI" => Ok(Self::Type(NetworkType::Wifi)),
                "WIRED" => Ok(Self::Type(NetworkType::Wired)),
                "CELLULAR" => Ok(Self::Type(NetworkType::Cellular)),
                _ => Err(format!(
                    "TYPE expression `{value}` expects WIFI, WIRED, or CELLULAR"
                )),
            },
            "MCCMNC"
                if !argument.is_empty() && argument.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Ok(Self::MccMnc(argument.to_string()))
            }
            "MCCMNC" => Err(format!(
                "MCCMNC expression `{value}` requires decimal carrier digits"
            )),
            _ => Err(format!("unknown subnet expression `{value}`")),
        }
    }

    pub(crate) fn matches(&self, network: &NetworkSnapshot) -> bool {
        match self {
            Self::Ssid(pattern) => network
                .ssid
                .as_deref()
                .is_some_and(|ssid| glob_match(pattern, ssid, false)),
            Self::Bssid(pattern) => network
                .bssid
                .as_deref()
                .is_some_and(|bssid| glob_match(pattern, bssid, true)),
            Self::Router(expected) => network.routers.contains(expected),
            Self::Type(expected) => network.network_type == Some(*expected),
            Self::MccMnc(expected) => {
                network.network_type != Some(NetworkType::Wifi)
                    && network.mccmnc.as_deref() == Some(expected)
            }
            Self::Bare(pattern) => {
                let ssid = network.ssid.as_deref().is_some_and(|ssid| {
                    if pattern.contains(['*', '?']) {
                        glob_match(pattern, ssid, false)
                    } else {
                        pattern == ssid
                    }
                });
                let bssid = network
                    .bssid
                    .as_deref()
                    .is_some_and(|bssid| pattern.eq_ignore_ascii_case(bssid));
                let router = network
                    .routers
                    .iter()
                    .any(|router| pattern == &router.to_string());
                ssid || bssid || router
            }
        }
    }
}

type NetworkCache = OnceLock<Mutex<Option<(Instant, NetworkSnapshot)>>>;
static NETWORK_CACHE: NetworkCache = OnceLock::new();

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

fn parse_ping_milliseconds(output: &str) -> Option<u64> {
    output
        .split_whitespace()
        .find_map(|word| word.strip_prefix("time="))
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| value.round() as u64)
}

pub(crate) fn current() -> NetworkSnapshot {
    let cache = NETWORK_CACHE.get_or_init(|| Mutex::new(None));
    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((captured_at, snapshot)) = cache.as_ref()
        && captured_at.elapsed() < CACHE_TTL
    {
        return snapshot.clone();
    }
    let snapshot = capture();
    *cache = Some((Instant::now(), snapshot.clone()));
    snapshot
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn invalidate() {
    if let Some(cache) = NETWORK_CACHE.get() {
        *cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

fn capture() -> NetworkSnapshot {
    let ssid = env_value("SPIKE_SSID");
    let bssid = env_value("SPIKE_BSSID");
    let mccmnc = env_value("SPIKE_MCCMNC");
    let cellular_radio = env_value("SPIKE_CELLULAR_RADIO");
    let (routers, default_interface) = default_routes();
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

fn default_routes() -> (Vec<IpAddr>, Option<String>) {
    let mut candidates = Vec::new();
    if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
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
    if let Ok(routes) = std::fs::read_to_string("/proc/net/ipv6_route") {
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

#[cfg(target_os = "macos")]
pub(crate) fn default_route_interface() -> anyhow::Result<String> {
    let ipv4 = macos_default_route("-inet").map(|(_, interface)| interface);
    let ipv6 = macos_default_route("-inet6").map(|(_, interface)| interface);
    let direct = [ipv4.as_deref(), ipv6.as_deref()]
        .into_iter()
        .flatten()
        .filter(|interface| {
            !interface.starts_with("utun") && !interface.starts_with("ipsec") && *interface != "lo0"
        })
        .collect::<std::collections::BTreeSet<_>>();
    anyhow::ensure!(
        direct.len() <= 1,
        "macOS IPv4 and IPv6 default routes use different physical interfaces ({})",
        direct.iter().copied().collect::<Vec<_>>().join(" and ")
    );
    if let Some(interface) = direct.into_iter().next() {
        return Ok(interface.to_string());
    }

    let reachable = macos_reachable_interfaces()?;
    for family in ["-inet", "-inet6"] {
        for interface in &reachable {
            if !interface.starts_with("utun")
                && !interface.starts_with("ipsec")
                && interface != "lo0"
                && macos_route_query(family, Some(interface)).is_ok()
            {
                return Ok(interface.clone());
            }
        }
    }
    anyhow::bail!("macOS has no reachable physical default-route interface")
}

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
    ensure!(
        output.status.success(),
        "query macOS default route failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let output = String::from_utf8_lossy(&output.stdout);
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
    let mut interfaces = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((name, detail)) = line.trim().split_once(':') else {
            continue;
        };
        let name = name.trim();
        if detail.trim_start().starts_with("flags")
            && name != "REACH"
            && !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            && !interfaces.iter().any(|existing| existing == name)
        {
            interfaces.push(name.to_string());
        }
    }
    ensure!(
        !interfaces.is_empty(),
        "macOS reachability did not report any interfaces"
    );
    Ok(interfaces)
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

fn glob_match(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    let pattern = pattern.chars().collect::<Vec<_>>();
    let text = text.chars().collect::<Vec<_>>();
    let equal = |left: char, right: char| {
        left == right || (ascii_case_insensitive && left.eq_ignore_ascii_case(&right))
    };
    let (mut pattern_index, mut text_index) = (0, 0);
    let (mut star, mut star_text) = (None, 0);
    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?' || equal(pattern[pattern_index], text[text_index]))
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star = Some(pattern_index);
            star_text = text_index;
            pattern_index += 1;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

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
