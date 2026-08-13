//! Fail-closed client and forwarding boundaries for Linux transparent capture.

use crate::profile::Profile;
use crate::runtime::capture::gateway_restricted_to_lan;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_GATEWAY_INTERFACES: usize = 32;
const MAX_GATEWAY_CLIENT_CIDRS: usize = 256;
const REJECTION_LOGS_PER_SECOND: u64 = 10;
const REJECTION_COUNT_BITS: u32 = 16;
const REJECTION_COUNT_MASK: u64 = (1 << REJECTION_COUNT_BITS) - 1;

const DEFAULT_LAN_CLIENT_CIDRS: [&str; 5] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Immutable CLI boundary used by TUN auto-route and TPROXY plans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayConfig {
    pub interfaces: Vec<String>,
    pub client_cidrs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct GatewayRuntimeConfig {
    policy: GatewayConfig,
    trusted_local_ips: Vec<IpAddr>,
}

impl GatewayRuntimeConfig {
    pub(crate) fn new(
        policy: GatewayConfig,
        trusted_local_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self {
            policy,
            trusted_local_ips: trusted_local_ips.into_iter().collect(),
        }
    }
}

impl GatewayConfig {
    pub fn is_configured(&self) -> bool {
        !self.interfaces.is_empty() || !self.client_cidrs.is_empty()
    }
}

/// Effective, auditable gateway policy after applying the Profile default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPlan {
    pub forwarding_enabled: bool,
    pub interfaces: Vec<String>,
    pub restricted_to_lan: bool,
    pub client_restriction: GatewayClientRestriction,
    pub client_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayClientRestriction {
    Disabled,
    Lan,
    Explicit,
    Unrestricted,
}

impl GatewayPlan {
    /// Compile without probing interfaces or changing the host.
    ///
    /// Requirement markers retain capture-plan's current non-evaluated
    /// behavior; this layer only consumes its effective gateway boolean.
    pub fn compile(profile: &Profile, config: &GatewayConfig) -> Result<Self> {
        let mut interfaces = config
            .interfaces
            .iter()
            .map(|interface| interface.trim().to_string())
            .collect::<Vec<_>>();
        for interface in &interfaces {
            validate_interface(interface)?;
            ensure!(
                interface != "lo",
                "gateway interface `lo` is reserved for local transparent capture"
            );
        }
        interfaces.sort();
        interfaces.dedup();
        ensure!(
            interfaces.len() <= MAX_GATEWAY_INTERFACES,
            "at most {MAX_GATEWAY_INTERFACES} gateway interfaces are supported"
        );

        ensure!(
            !interfaces.is_empty() || config.client_cidrs.is_empty(),
            "--gateway-client-cidr requires at least one --gateway-interface"
        );
        ensure!(
            config.client_cidrs.len() <= MAX_GATEWAY_CLIENT_CIDRS,
            "at most {MAX_GATEWAY_CLIENT_CIDRS} gateway client CIDRs are supported"
        );
        let mut explicit_cidrs = config
            .client_cidrs
            .iter()
            .map(|value| {
                Ipv4Prefix::from_str(value)
                    .with_context(|| format!("invalid gateway client CIDR `{value}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        explicit_cidrs.sort();
        explicit_cidrs.dedup();
        if explicit_cidrs.contains(&Ipv4Prefix::DEFAULT) {
            explicit_cidrs = vec![Ipv4Prefix::DEFAULT];
        }

        let restricted_to_lan = gateway_restricted_to_lan(profile).map_err(|issue| {
            anyhow::anyhow!(
                "{} line {} value {:?}: {}",
                issue.key,
                issue.line,
                issue.value,
                issue.message
            )
        })?;
        let forwarding_enabled = !interfaces.is_empty();
        let (client_restriction, client_cidrs) = if !forwarding_enabled {
            (GatewayClientRestriction::Disabled, Vec::new())
        } else if !explicit_cidrs.is_empty() {
            (GatewayClientRestriction::Explicit, explicit_cidrs)
        } else if restricted_to_lan {
            (
                GatewayClientRestriction::Lan,
                DEFAULT_LAN_CLIENT_CIDRS
                    .iter()
                    .map(|value| Ipv4Prefix::from_str(value).expect("static LAN CIDR is valid"))
                    .collect(),
            )
        } else {
            (
                GatewayClientRestriction::Unrestricted,
                vec![Ipv4Prefix::DEFAULT],
            )
        };

        Ok(Self {
            forwarding_enabled,
            interfaces,
            restricted_to_lan,
            client_restriction,
            client_cidrs: client_cidrs
                .into_iter()
                .map(|prefix| prefix.to_string())
                .collect(),
        })
    }

    pub fn summary_lines(&self) -> Vec<String> {
        vec![
            format!("gateway.forwarding={}", self.forwarding_enabled),
            format!(
                "gateway.interfaces={}",
                if self.interfaces.is_empty() {
                    "none".into()
                } else {
                    self.interfaces.join(",")
                }
            ),
            format!("gateway.restricted-to-lan={}", self.restricted_to_lan),
            format!(
                "gateway.client-restriction={}",
                self.client_restriction.as_str()
            ),
            format!(
                "gateway.client-cidrs={}",
                if self.client_cidrs.is_empty() {
                    "none".into()
                } else {
                    self.client_cidrs.join(",")
                }
            ),
        ]
    }

    pub(crate) fn client_prefixes(&self) -> impl Iterator<Item = Ipv4Prefix> + '_ {
        self.client_cidrs
            .iter()
            .map(|value| Ipv4Prefix::from_str(value).expect("gateway plan contains canonical CIDR"))
    }

    fn allows_forwarded_source(&self, source: Ipv4Addr) -> bool {
        self.client_prefixes().any(|prefix| prefix.contains(source))
    }
}

impl GatewayClientRestriction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Lan => "lan",
            Self::Explicit => "explicit",
            Self::Unrestricted => "unrestricted",
        }
    }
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

/// Runtime admission guard layered behind the kernel interface/CIDR plan.
#[derive(Debug)]
pub(crate) struct GatewayRuntimePolicy {
    plan: GatewayPlan,
    local_ips: BTreeSet<IpAddr>,
    rejection_window: AtomicU64,
}

impl GatewayRuntimePolicy {
    pub(crate) fn activate(profile: &Profile, config: &GatewayRuntimeConfig) -> Result<Self> {
        let plan = GatewayPlan::compile(profile, &config.policy)?;
        let addresses = if_addrs::get_if_addrs().context("enumerate local gateway interfaces")?;
        let available = addresses
            .iter()
            .map(|interface| interface.name.as_str())
            .collect::<BTreeSet<_>>();
        for interface in &plan.interfaces {
            ensure!(
                available.contains(interface.as_str()),
                "gateway interface `{interface}` does not exist in this network namespace"
            );
            ensure!(
                addresses.iter().any(|address| {
                    address.name == *interface && matches!(address.ip(), IpAddr::V4(_))
                }),
                "gateway interface `{interface}` has no IPv4 address"
            );
        }
        if plan.forwarding_enabled {
            check_ipv4_forwarding()?;
        }
        let mut local_ips = addresses
            .into_iter()
            .map(|interface| interface.ip())
            .collect::<BTreeSet<_>>();
        local_ips.extend(config.trusted_local_ips.iter().copied());
        Ok(Self {
            plan,
            local_ips,
            rejection_window: AtomicU64::new(0),
        })
    }

    pub(crate) fn plan(&self) -> &GatewayPlan {
        &self.plan
    }

    pub(crate) fn authorize(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        capture: &'static str,
    ) -> Result<GatewayClientScope> {
        let source_ip = source.ip();
        if source_ip.is_loopback() || self.local_ips.contains(&source_ip) {
            return Ok(GatewayClientScope::Local);
        }
        let IpAddr::V4(source_ipv4) = source_ip else {
            return self.reject(source, destination, capture, "ipv6-forwarding-not-enabled");
        };
        if !self.plan.forwarding_enabled {
            return self.reject(source, destination, capture, "forwarding-not-enabled");
        }
        if !self.plan.allows_forwarded_source(source_ipv4) {
            return self.reject(source, destination, capture, "source-cidr-not-allowed");
        }
        Ok(GatewayClientScope::Forwarded)
    }

    fn reject<T>(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        capture: &'static str,
        reason: &'static str,
    ) -> Result<T> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if let Some(suppressed) = take_rejection_log_slot(&self.rejection_window, now) {
            tracing::warn!(
                %source,
                %destination,
                capture,
                reason,
                interfaces = %self.plan.interfaces.join(","),
                client_cidrs = %self.plan.client_cidrs.join(","),
                suppressed_previous_second = suppressed,
                "gateway client rejected"
            );
        }
        bail!("gateway client {source} rejected ({reason})")
    }

    #[cfg(test)]
    fn for_test(plan: GatewayPlan, local_ipv4: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        Self {
            plan,
            local_ips: local_ipv4.into_iter().map(IpAddr::V4).collect(),
            rejection_window: AtomicU64::new(0),
        }
    }
}

fn check_ipv4_forwarding() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let value = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .context("read /proc/sys/net/ipv4/ip_forward")?;
        ensure_ipv4_forwarding_enabled(&value)
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("gateway forwarding is supported only on Linux")
    }
}

#[cfg(any(target_os = "linux", test))]
fn ensure_ipv4_forwarding_enabled(value: &str) -> Result<()> {
    ensure!(
        value.trim() == "1",
        "IPv4 forwarding is disabled; set net.ipv4.ip_forward=1 before enabling gateway interfaces"
    );
    Ok(())
}

fn take_rejection_log_slot(window: &AtomicU64, second: u64) -> Option<u64> {
    let epoch = second << REJECTION_COUNT_BITS;
    loop {
        let current = window.load(Ordering::Relaxed);
        let current_second = current >> REJECTION_COUNT_BITS;
        let current_count = current & REJECTION_COUNT_MASK;
        let (next, allowed, suppressed) = if current_second != second {
            (
                epoch | 1,
                true,
                current_count.saturating_sub(REJECTION_LOGS_PER_SECOND),
            )
        } else if current_count < REJECTION_LOGS_PER_SECOND {
            (current + 1, true, 0)
        } else {
            (
                current.saturating_add(1).min(epoch | REJECTION_COUNT_MASK),
                false,
                0,
            )
        };
        if window
            .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return allowed.then_some(suppressed);
        }
    }
}

fn validate_interface(interface: &str) -> Result<()> {
    ensure!(!interface.is_empty(), "gateway interface name is empty");
    ensure!(
        interface.len() < libc::IFNAMSIZ,
        "gateway interface `{interface}` is too long"
    );
    ensure!(
        !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "gateway interface `{interface}` contains unsupported characters"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Ipv4Prefix {
    network: u32,
    prefix: u8,
}

impl Ipv4Prefix {
    pub(crate) const DEFAULT: Self = Self {
        network: 0,
        prefix: 0,
    };

    fn contains(self, address: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        u32::from(address) & mask == self.network
    }
}

impl FromStr for Ipv4Prefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address.trim(), prefix.trim().parse::<u8>()?),
            None => (value, 32),
        };
        let address = address.parse::<Ipv4Addr>()?;
        ensure!(prefix <= 32, "IPv4 prefix exceeds 32");
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok(Self {
            network: u32::from(address) & mask,
            prefix,
        })
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            Ipv4Addr::from(self.network),
            self.prefix
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn profile(general: &str) -> Profile {
        parse_str(
            &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn gateway_is_local_only_until_an_interface_is_explicitly_allowed() {
        let plan = GatewayPlan::compile(&profile(""), &GatewayConfig::default()).unwrap();
        assert!(!plan.forwarding_enabled);
        assert_eq!(plan.client_restriction, GatewayClientRestriction::Disabled);
        assert!(plan.interfaces.is_empty());
        assert!(plan.client_cidrs.is_empty());
    }

    #[test]
    fn lan_default_and_explicit_cidrs_are_canonical_and_auditable() {
        let lan = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["eth1".into(), "eth0".into(), "eth1".into()],
                client_cidrs: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(lan.interfaces, ["eth0", "eth1"]);
        assert_eq!(lan.client_restriction, GatewayClientRestriction::Lan);
        assert_eq!(lan.client_cidrs, DEFAULT_LAN_CLIENT_CIDRS);

        let explicit = GatewayPlan::compile(
            &profile("gateway-restricted-to-lan = true"),
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["192.168.1.99/24".into(), "192.168.1.0/24".into()],
            },
        )
        .unwrap();
        assert_eq!(
            explicit.client_restriction,
            GatewayClientRestriction::Explicit
        );
        assert_eq!(explicit.client_cidrs, ["192.168.1.0/24"]);
    }

    #[test]
    fn profile_can_explicitly_allow_any_source_without_evaluating_requirement() {
        let plan = GatewayPlan::compile(
            &profile("gateway-restricted-to-lan = false #!REQUIREMENT SYSTEM==\"macOS\""),
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: Vec::new(),
            },
        )
        .unwrap();
        assert!(!plan.restricted_to_lan);
        assert_eq!(
            plan.client_restriction,
            GatewayClientRestriction::Unrestricted
        );
        assert_eq!(plan.client_cidrs, ["0.0.0.0/0"]);
    }

    #[test]
    fn cidr_without_interface_and_unsafe_interface_names_fail_closed() {
        let error = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: Vec::new(),
                client_cidrs: vec!["10.0.0.0/8".into()],
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires at least one"));
        for interface in ["lo", "-eth0", "eth/0", ""] {
            assert!(
                GatewayPlan::compile(
                    &profile(""),
                    &GatewayConfig {
                        interfaces: vec![interface.into()],
                        client_cidrs: Vec::new(),
                    },
                )
                .is_err(),
                "accepted {interface:?}"
            );
        }
    }

    #[test]
    fn runtime_policy_preserves_local_sources_and_rejects_other_clients() {
        let plan = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["10.0.0.0/8".into()],
            },
        )
        .unwrap();
        let policy = GatewayRuntimePolicy::for_test(plan, [Ipv4Addr::new(203, 0, 113, 5)]);
        let destination = "198.51.100.1:443".parse().unwrap();
        assert_eq!(
            policy
                .authorize("203.0.113.5:40000".parse().unwrap(), destination, "test")
                .unwrap(),
            GatewayClientScope::Local
        );
        assert_eq!(
            policy
                .authorize("10.1.2.3:40000".parse().unwrap(), destination, "test")
                .unwrap(),
            GatewayClientScope::Forwarded
        );
        assert!(
            policy
                .authorize("192.0.2.3:40000".parse().unwrap(), destination, "test")
                .is_err()
        );

        let local_only = GatewayRuntimePolicy::for_test(
            GatewayPlan::compile(&profile(""), &GatewayConfig::default()).unwrap(),
            [Ipv4Addr::new(203, 0, 113, 5)],
        );
        let error = local_only
            .authorize("10.1.2.3:40000".parse().unwrap(), destination, "test")
            .unwrap_err();
        assert!(error.to_string().contains("forwarding-not-enabled"));
    }

    #[test]
    fn runtime_activation_rejects_an_unknown_interface() {
        let interface = format!("spk{}", std::process::id());
        let error = GatewayRuntimePolicy::activate(
            &profile(""),
            &GatewayRuntimeConfig::new(
                GatewayConfig {
                    interfaces: vec![interface.clone()],
                    client_cidrs: Vec::new(),
                },
                [],
            ),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("gateway interface `{interface}` does not exist"))
        );
    }

    #[test]
    fn runtime_activation_trusts_the_configured_tun_source_before_device_creation() {
        let tun_address = Ipv4Addr::new(198, 18, 0, 1);
        let tun_ipv6 = "fd00:6152::1".parse().unwrap();
        let policy = GatewayRuntimePolicy::activate(
            &profile(""),
            &GatewayRuntimeConfig::new(
                GatewayConfig::default(),
                [IpAddr::V4(tun_address), IpAddr::V6(tun_ipv6)],
            ),
        )
        .unwrap();
        assert_eq!(
            policy
                .authorize(
                    SocketAddr::from((tun_address, 40_000)),
                    "198.18.0.2:443".parse().unwrap(),
                    "test",
                )
                .unwrap(),
            GatewayClientScope::Local
        );
        assert_eq!(
            policy
                .authorize(
                    SocketAddr::new(IpAddr::V6(tun_ipv6), 40_000),
                    "[2001:db8::1]:443".parse().unwrap(),
                    "test",
                )
                .unwrap(),
            GatewayClientScope::Local
        );
        let forwarded = policy
            .authorize(
                "[2001:db8::10]:40000".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
                "test",
            )
            .unwrap_err();
        assert!(
            forwarded
                .to_string()
                .contains("ipv6-forwarding-not-enabled")
        );
    }

    #[test]
    fn forwarding_sysctl_requires_the_enabled_value() {
        ensure_ipv4_forwarding_enabled("1\n").unwrap();
        for value in ["0\n", "2\n", "enabled\n", ""] {
            let error = ensure_ipv4_forwarding_enabled(value).unwrap_err();
            assert!(error.to_string().contains("net.ipv4.ip_forward=1"));
        }
    }

    #[test]
    fn rejection_logging_is_bounded_and_reports_suppressed_windows() {
        let window = AtomicU64::new(0);
        for _ in 0..REJECTION_LOGS_PER_SECOND {
            assert_eq!(take_rejection_log_slot(&window, 100), Some(0));
        }
        assert_eq!(take_rejection_log_slot(&window, 100), None);
        assert_eq!(take_rejection_log_slot(&window, 100), None);
        assert_eq!(take_rejection_log_slot(&window, 101), Some(2));
    }
}
