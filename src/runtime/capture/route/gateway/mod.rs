//! Fail-closed client and forwarding boundaries for transparent capture.

#[cfg(any(target_os = "macos", windows))]
mod platform;

use crate::profile::Profile;
use crate::runtime::capture::gateway_restricted_to_lan;
use crate::runtime::capture::tun::TunDeviceConfig;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanReport};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use spike_control_types::GatewayClientRestriction;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EmbeddedTunPlan {
    pub schema_version: u32,
    pub mtu: u32,
    pub ipv4_address: String,
    pub ipv6_address: Option<String>,
    pub physical_interface: String,
    pub dns_server: String,
    pub capture_plan: Value,
}

impl EmbeddedTunPlan {
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn refresh_physical_interface(&mut self, interface: String) {
        if valid_outlet(&interface, cfg!(windows)) && self.physical_interface != interface {
            self.physical_interface = interface;
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn compile(profile: &Profile, physical_interface: String) -> Result<Self> {
        let capture = CapturePlanReport::compile(profile)
            .plan
            .context("invalid TUN capture plan")?;
        // Do not silently promise OS-specific include-all/local semantics that
        // traditional routes cannot enforce against competing network services.
        ensure!(
            !capture.network_scope.include_all_networks
                && !capture.network_scope.include_local_networks,
            "traditional TUN does not implement include-all-networks/include-local-networks"
        );
        let config = TunDeviceConfig::default().resolve_profile_ipv6(profile)?;
        let plan = Self {
            schema_version: 1,
            mtu: config.mtu,
            ipv4_address: config.ipv4_address.to_string(),
            ipv6_address: config.ipv6_address.map(|value| value.to_string()),
            physical_interface,
            dns_server: "198.18.0.2".into(),
            capture_plan: serde_json::to_value(capture)?,
        };
        plan.device_config()?;
        let general = crate::runtime::general::GeneralSettings::from_profile(profile);
        let mut dns = crate::runtime::dns::DnsConfig::from_general(profile, &general);
        plan.configure_dns(&mut dns, &general)?;
        Ok(plan)
    }

    pub(crate) fn device_config(&self) -> Result<TunDeviceConfig> {
        ensure!(
            self.schema_version == 1,
            "unsupported helper TUN plan version"
        );
        ensure!(
            self.mtu == 1500
                && self.ipv4_address == "198.18.0.1/15"
                && self.dns_server == "198.18.0.2",
            "unexpected TUN interface or DNS settings"
        );
        ensure!(
            self.ipv6_address
                .as_deref()
                .is_none_or(|v| v == "fd00:6152::1/64"),
            "unexpected TUN IPv6 address"
        );
        ensure!(
            valid_outlet(&self.physical_interface, cfg!(windows)),
            "invalid physical TUN outlet"
        );
        Ok(TunDeviceConfig {
            ipv6_address: self
                .ipv6_address
                .as_ref()
                .map(|v| v.parse())
                .transpose()
                .map_err(anyhow::Error::msg)?,
            ..Default::default()
        })
    }

    /// Whether `profile` captures differently from this attached plan. The
    /// host routes stay on the attached plan until it restarts Enhanced Mode.
    pub(crate) fn capture_changed(&self, profile: &Profile) -> Result<bool> {
        let capture = CapturePlanReport::compile(profile)
            .plan
            .context("invalid TUN capture plan")?;
        self.device_config()?;
        Ok(serde_json::to_value(capture)? != self.capture_plan)
    }

    pub(crate) fn configure_dns(
        &self,
        dns: &mut crate::runtime::dns::DnsConfig,
        general: &crate::runtime::general::GeneralSettings,
    ) -> Result<()> {
        // Pure plan preparation has no network effects and no captured DNS
        // context yet. The real startup attaches its original resolver view
        // before this method, and reloads retain that same immutable view.
        if let Some(context) = &dns.capture_dns {
            ensure!(
                !dns.use_system_resolvers
                    || !dns.servers.is_empty()
                    || !dns.encrypted.is_empty()
                    || context.has_system_upstream(),
                "the pre-capture network has no usable DNS resolver"
            );
        }
        dns.validate_capture_dns_endpoints()?;
        let stub = format!("{}:53", self.dns_server).parse()?;
        ensure!(
            !dns.servers.contains(&stub),
            "TUN DNS cannot use its own stub as upstream"
        );
        let rule = crate::runtime::dns::DnsHijackRule::Exact(stub);
        if !dns.hijack_rules.contains(&rule) {
            dns.hijack_rules.push(rule);
        }
        dns.fake_ip_enabled = !general.always_real_ip.covers_all();
        // Captured packets are handled by the userspace DNS responder. Do not
        // also bind wildcard :53 and intercept an original loopback resolver.
        dns.hijack_binds.clear();
        // Keep the Profile's encrypted-DNS follow-outbound preference. Both
        // DIRECT and policy-routed DNS use protected sockets during capture.
        Ok(())
    }
}

/// Resolver setup for an interface an Android `VpnService` established: the
/// service advertises the address after the TUN host address as the DNS
/// server, and captured queries to it are answered by the userspace
/// responder with fake IPs unless the Profile asks for real addresses.
#[cfg(target_os = "android")]
pub(crate) fn configure_vpn_service_dns(
    tun: &TunDeviceConfig,
    dns: &mut crate::runtime::dns::DnsConfig,
    general: &crate::runtime::general::GeneralSettings,
) -> Result<()> {
    let host = u32::from(tun.ipv4_address.address());
    let stub = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(host.wrapping_add(1))), 53);
    ensure!(
        !dns.servers.contains(&stub),
        "TUN DNS cannot use its own stub as upstream"
    );
    let rule = crate::runtime::dns::DnsHijackRule::Exact(stub);
    if !dns.hijack_rules.contains(&rule) {
        dns.hijack_rules.push(rule);
    }
    dns.fake_ip_enabled = !general.always_real_ip.covers_all();
    dns.hijack_binds.clear();
    Ok(())
}

/// Unix outlets are kernel interface names. Windows outlets are adapter
/// aliases, friendly names such as `Wi-Fi` or `Ethernet 2` that bind by alias.
pub(crate) fn valid_outlet(name: &str, windows: bool) -> bool {
    if windows {
        return !name.is_empty()
            && name.len() <= 63
            && name.trim() == name
            && !name.chars().any(char::is_control)
            && !name.eq_ignore_ascii_case(crate::runtime::network::WINDOWS_TUN_ADAPTER);
    }
    !name.is_empty()
        && name.len() < 16
        && !name.starts_with("utun")
        && !name.starts_with('-')
        && name != "lo0"
        && name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-' | b'.'))
}
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, atomic::AtomicBool};

const MAX_GATEWAY_INTERFACES: usize = 32;
const MAX_GATEWAY_CLIENT_CIDRS: usize = 256;
const REJECTION_LOGS_PER_SECOND: u64 = 10;
const REJECTION_COUNT_BITS: u32 = 16;
const REJECTION_COUNT_MASK: u64 = (1 << REJECTION_COUNT_BITS) - 1;

const DEFAULT_LAN_CLIENT_CIDRS: [&str; 7] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// Immutable CLI boundary used by TUN auto-route and TPROXY plans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayConfig {
    pub interfaces: Vec<String>,
    pub client_cidrs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GatewayRuntimeConfig {
    policy: GatewayConfig,
    trusted_local_ips: Vec<IpAddr>,
    tun: Option<TunDeviceConfig>,
    outbound_interface: Option<crate::runtime::outbound::InterfaceBinding>,
    helper_tun_plan: Option<EmbeddedTunPlan>,
    capture_dns: Option<std::sync::Arc<crate::runtime::dns::CaptureDnsContext>>,
    managed_enabled: Option<Arc<AtomicBool>>,
}

impl GatewayRuntimeConfig {
    #[cfg(any(target_os = "macos", windows))]
    pub fn managed_gateway_enabled(&self) -> bool {
        self.managed_enabled
            .as_ref()
            .is_some_and(|enabled| enabled.load(Ordering::Acquire))
    }
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn disable_managed_gateway(&self) {
        if let Some(enabled) = &self.managed_enabled {
            enabled.store(false, Ordering::Release);
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub fn enable_managed_gateway(&self) {
        if let Some(enabled) = &self.managed_enabled {
            enabled.store(true, Ordering::Release);
        }
    }
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn with_gateway_enabled(&self, enabled: bool) -> Result<Self> {
        let plan = self
            .helper_tun_plan()
            .context("gateway requires an attached managed TUN")?;
        let mut next = self.clone();
        next.policy = if enabled {
            GatewayConfig {
                interfaces: vec![plan.physical_interface.clone()],
                client_cidrs: Vec::new(),
            }
        } else {
            GatewayConfig::default()
        };
        if enabled {
            // A later enable must not reopen policies retained by an older snapshot.
            next.managed_enabled = Some(Arc::new(AtomicBool::new(false)));
        }
        Ok(next)
    }

    pub fn new(policy: GatewayConfig, trusted_local_ips: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            policy,
            trusted_local_ips: trusted_local_ips.into_iter().collect(),
            tun: None,
            outbound_interface: None,
            helper_tun_plan: None,
            capture_dns: None,
            managed_enabled: None,
        }
    }

    pub(crate) fn with_tun(mut self, tun: Option<TunDeviceConfig>) -> Self {
        self.tun = tun;
        self
    }

    pub(crate) fn with_outbound_interface(
        mut self,
        interface: Option<crate::runtime::outbound::InterfaceBinding>,
    ) -> Self {
        self.outbound_interface = interface;
        self
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn with_refreshed_outlet(
        mut self,
        binding: crate::runtime::outbound::InterfaceBinding,
        interface_name: String,
    ) -> Self {
        self.outbound_interface = Some(binding);
        if let Some(plan) = &mut self.helper_tun_plan {
            plan.refresh_physical_interface(interface_name);
        }
        self
    }

    pub fn with_helper_tun_plan(mut self, plan: Option<EmbeddedTunPlan>) -> Self {
        if plan.is_some() && self.managed_enabled.is_none() {
            self.managed_enabled = Some(Arc::new(AtomicBool::new(self.policy.is_configured())));
        }
        self.helper_tun_plan = plan;
        self
    }

    pub(crate) fn with_capture_dns(
        mut self,
        context: Option<std::sync::Arc<crate::runtime::dns::CaptureDnsContext>>,
    ) -> Self {
        self.capture_dns = context;
        self
    }

    pub(crate) fn capture_dns(
        &self,
    ) -> Option<std::sync::Arc<crate::runtime::dns::CaptureDnsContext>> {
        self.capture_dns.clone()
    }

    pub(crate) fn helper_tun_plan(&self) -> Option<&EmbeddedTunPlan> {
        self.helper_tun_plan.as_ref()
    }

    /// The interface an Android `VpnService` established and handed over.
    #[cfg(target_os = "android")]
    pub(crate) fn vpn_service_tun(&self) -> Option<&TunDeviceConfig> {
        self.tun.as_ref().filter(|_| self.helper_tun_plan.is_none())
    }

    pub(crate) fn outbound_interface(&self) -> Option<crate::runtime::outbound::InterfaceBinding> {
        self.outbound_interface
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
    #[serde(default)]
    pub ipv6_forwarding_enabled: bool,
    /// IPv6 capability of the active TUN or TPROXY capture, independent of client admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_ipv6_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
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
            #[cfg(target_os = "macos")]
            ensure!(
                interface != "lo0" && !interface.starts_with("utun"),
                "gateway interface `{interface}` is reserved for local transparent capture"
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
                IpPrefix::from_str(value)
                    .with_context(|| format!("invalid gateway client CIDR `{value}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        explicit_cidrs.sort();
        explicit_cidrs.dedup();
        if explicit_cidrs.contains(&IpPrefix::IPV4_DEFAULT) {
            explicit_cidrs.retain(|prefix| !matches!(prefix.address(), IpAddr::V4(_)));
            explicit_cidrs.push(IpPrefix::IPV4_DEFAULT);
        }
        if explicit_cidrs.contains(&IpPrefix::IPV6_DEFAULT) {
            explicit_cidrs.retain(|prefix| !matches!(prefix.address(), IpAddr::V6(_)));
            explicit_cidrs.push(IpPrefix::IPV6_DEFAULT);
        }
        explicit_cidrs.sort();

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
                    .map(|value| IpPrefix::from_str(value).expect("static LAN CIDR is valid"))
                    .collect(),
            )
        } else {
            (
                GatewayClientRestriction::Unrestricted,
                vec![IpPrefix::IPV4_DEFAULT, IpPrefix::IPV6_DEFAULT],
            )
        };

        let ipv6_forwarding_enabled = forwarding_enabled
            && !cfg!(any(target_os = "macos", windows))
            && client_cidrs.iter().any(|prefix| prefix.address().is_ipv6());
        Ok(Self {
            forwarding_enabled,
            interfaces,
            restricted_to_lan,
            client_restriction,
            client_cidrs: client_cidrs
                .into_iter()
                .map(|prefix| prefix.to_string())
                .collect(),
            ipv6_forwarding_enabled,
            capture_ipv6_enabled: None,
            last_error: None,
        })
    }

    pub(crate) fn with_runtime_status(
        mut self,
        startup_capture_ipv6: Option<bool>,
        last_error: Option<String>,
    ) -> Self {
        // A hot attachment has no startup device. Keep the active snapshot's family.
        self.capture_ipv6_enabled = startup_capture_ipv6.or(self.capture_ipv6_enabled);
        self.last_error = last_error;
        self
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

    pub(crate) fn client_prefixes(&self) -> impl Iterator<Item = IpPrefix> + '_ {
        self.client_cidrs
            .iter()
            .map(|value| IpPrefix::from_str(value).expect("gateway plan contains canonical CIDR"))
    }

    pub(crate) fn ipv4_client_cidrs(&self) -> impl Iterator<Item = &str> {
        self.client_cidrs.iter().filter_map(|value| {
            value
                .split_once('/')
                .and_then(|(address, _)| address.parse::<Ipv4Addr>().ok())
                .map(|_| value.as_str())
        })
    }

    pub(crate) fn ipv6_client_cidrs(&self) -> impl Iterator<Item = &str> {
        self.client_cidrs.iter().filter_map(|value| {
            value
                .split_once('/')
                .and_then(|(address, _)| address.parse::<Ipv6Addr>().ok())
                .map(|_| value.as_str())
        })
    }

    fn allows_forwarded_source(&self, source: IpAddr) -> bool {
        self.client_prefixes().any(|prefix| prefix.contains(source))
    }
}

pub(crate) use crate::runtime::network::GatewayClientScope;

/// Runtime admission guard layered behind the kernel interface/CIDR plan.
#[derive(Debug)]
pub(crate) struct GatewayRuntimePolicy {
    plan: GatewayPlan,
    local_ips: BTreeSet<IpAddr>,
    rejection_window: AtomicU64,
    capture_restart_required: bool,
    managed_enabled: Option<Arc<AtomicBool>>,
}

impl GatewayRuntimePolicy {
    pub(crate) fn activate(profile: &Profile, config: &GatewayRuntimeConfig) -> Result<Self> {
        let attached = config.helper_tun_plan();
        let capture_restart_required = match attached {
            Some(plan) => plan.capture_changed(profile)?,
            None => false,
        };
        let mut plan = GatewayPlan::compile(profile, &config.policy)?;
        // Reloading the Profile does not reconfigure the host's attached device.
        plan.capture_ipv6_enabled = attached.map(|tun| tun.ipv6_address.is_some());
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
                addresses.iter().any(|address| address.name == *interface),
                "gateway interface `{interface}` has no IP address"
            );
        }
        if plan.forwarding_enabled {
            let ipv6_capture_enabled = CapturePlanReport::compile(profile)
                .plan
                .is_some_and(|capture| capture.ipv6.mode != CaptureIpv6Mode::Off);
            let needs_ipv4 = plan
                .client_prefixes()
                .any(|prefix| matches!(prefix.address(), IpAddr::V4(_)));
            let needs_ipv6 = plan
                .client_prefixes()
                .any(|prefix| matches!(prefix.address(), IpAddr::V6(_)))
                && ipv6_capture_enabled;
            check_forwarding(
                needs_ipv4,
                needs_ipv6,
                &plan.interfaces,
                config.tun.as_ref(),
            )?;
            if needs_ipv4 && let Some(tun) = config.tun.as_ref() {
                check_tun_reverse_path_filter(tun)?;
            }
        }
        let mut local_ips = addresses
            .into_iter()
            .map(|interface| interface.ip())
            .collect::<BTreeSet<_>>();
        local_ips.extend(config.trusted_local_ips.iter().copied());
        if let Some(tun) = config.tun.clone() {
            let tun = tun.resolve_profile_ipv6(profile)?;
            local_ips.insert(IpAddr::V4(tun.ipv4_address.address()));
            if let Some(address) = tun.ipv6_address {
                local_ips.insert(IpAddr::V6(address.address()));
            }
        }
        Ok(Self {
            plan,
            local_ips,
            rejection_window: AtomicU64::new(0),
            capture_restart_required,
            managed_enabled: config.managed_enabled.clone(),
        })
    }

    pub(crate) fn interfaces(&self) -> &[String] {
        &self.plan.interfaces
    }

    pub(crate) fn log_active_policy(&self) {
        tracing::info!(
            forwarding = self.plan.forwarding_enabled,
            interfaces = %self.plan.interfaces.join(","),
            client_restriction = self.plan.client_restriction.as_str(),
            client_cidrs = %self.plan.client_cidrs.join(","),
            "transparent gateway policy active"
        );
    }

    pub(crate) fn effective_plan(&self) -> GatewayPlan {
        let mut plan = self.plan.clone();
        if self
            .managed_enabled
            .as_ref()
            .is_some_and(|enabled| !enabled.load(Ordering::Acquire))
        {
            plan.forwarding_enabled = false;
            plan.ipv6_forwarding_enabled = false;
            plan.interfaces.clear();
            plan.client_cidrs.clear();
            plan.client_restriction = GatewayClientRestriction::Disabled;
        }
        plan
    }

    /// The profile captures differently from the host-managed TUN, which
    /// applies the change only after the host restarts Enhanced Mode.
    pub(crate) fn capture_restart_required(&self) -> bool {
        self.capture_restart_required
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
        if !self.plan.forwarding_enabled
            || self
                .managed_enabled
                .as_ref()
                .is_some_and(|enabled| !enabled.load(Ordering::Acquire))
        {
            return self.reject(source, destination, capture, "forwarding-not-enabled");
        }
        #[cfg(any(target_os = "macos", windows))]
        if source_ip.is_ipv6() {
            return self.reject(
                source,
                destination,
                capture,
                "ipv6-forwarding-not-supported",
            );
        }
        if !self.plan.allows_forwarded_source(source_ip) {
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
    fn for_test(plan: GatewayPlan, local_ips: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            plan,
            local_ips: local_ips.into_iter().collect(),
            rejection_window: AtomicU64::new(0),
            capture_restart_required: false,
            managed_enabled: None,
        }
    }
}

fn check_forwarding(
    ipv4: bool,
    ipv6: bool,
    interfaces: &[String],
    tun: Option<&TunDeviceConfig>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = (interfaces, tun);
        if ipv4 {
            let value = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
                .context("read /proc/sys/net/ipv4/ip_forward")?;
            ensure_forwarding_enabled(&value, "net.ipv4.ip_forward")?;
        }
        if ipv6 {
            let value = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                .context("read /proc/sys/net/ipv6/conf/all/forwarding")?;
            ensure_forwarding_enabled(&value, "net.ipv6.conf.all.forwarding")?;
        }
        Ok(())
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let _ = ipv6;
        platform::check_ipv4_forwarding(ipv4, interfaces, tun)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (ipv4, ipv6, interfaces, tun);
        bail!("gateway forwarding is not supported on this platform")
    }
}

fn check_tun_reverse_path_filter(tun: &TunDeviceConfig) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let all_path = "/proc/sys/net/ipv4/conf/all/rp_filter";
        let all = std::fs::read_to_string(all_path).with_context(|| format!("read {all_path}"))?;
        ensure_reverse_path_filter_compatible(&all, "net.ipv4.conf.all.rp_filter")?;

        let interface_path = std::path::PathBuf::from("/proc/sys/net/ipv4/conf")
            .join(&tun.name)
            .join("rp_filter");
        let (path, sysctl) = if interface_path.exists() {
            (
                interface_path,
                format!("net.ipv4.conf.{}.rp_filter", tun.name),
            )
        } else {
            (
                "/proc/sys/net/ipv4/conf/default/rp_filter".into(),
                "net.ipv4.conf.default.rp_filter".into(),
            )
        };
        let value =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        ensure_reverse_path_filter_compatible(&value, &sysctl)
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let _ = tun;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = tun;
        bail!("TUN gateway reverse-path filtering is supported only on Linux")
    }
}

pub(crate) fn parse_reverse_path_filter_mode(value: &str, sysctl: &str) -> Result<u8> {
    let mode = value
        .trim()
        .parse::<u8>()
        .with_context(|| format!("parse {sysctl}"))?;
    ensure!(
        mode <= 2,
        "{sysctl} has unsupported reverse-path filtering mode {mode}"
    );
    Ok(mode)
}

#[cfg(any(target_os = "linux", test))]
fn ensure_reverse_path_filter_compatible(value: &str, sysctl: &str) -> Result<()> {
    let mode = parse_reverse_path_filter_mode(value, sysctl)?;
    ensure!(
        mode != 1,
        "strict reverse-path filtering can drop asymmetric TUN gateway replies; set {sysctl}=0 or 2 before enabling IPv4 TUN gateway clients"
    );
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn ensure_forwarding_enabled(value: &str, sysctl: &str) -> Result<()> {
    ensure!(
        value.trim() == "1",
        "IP forwarding is disabled; set {sysctl}=1 before enabling gateway clients for this address family"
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

#[cfg(unix)]
const MAX_INTERFACE_NAME: usize = libc::IFNAMSIZ;
/// `IF_MAX_STRING_SIZE + 1` from the Windows IP Helper headers.
#[cfg(not(unix))]
const MAX_INTERFACE_NAME: usize = 257;

fn validate_interface(interface: &str) -> Result<()> {
    ensure!(!interface.is_empty(), "gateway interface name is empty");
    // Windows resolves adapter aliases such as `Ethernet 9`, which may contain
    // spaces and non-ASCII text.
    #[cfg(windows)]
    {
        ensure!(
            !interface.chars().any(char::is_control)
                && !interface.starts_with('-')
                && !interface.contains(['/', '\\']),
            "gateway interface `{interface}` contains unsupported characters"
        );
        ensure!(
            !interface.eq_ignore_ascii_case(crate::runtime::network::WINDOWS_TUN_ADAPTER),
            "gateway interface is reserved for local transparent capture"
        );
    }
    #[cfg(not(windows))]
    {
        ensure!(
            interface.len() < MAX_INTERFACE_NAME,
            "gateway interface `{interface}` is too long"
        );
        ensure!(
            !interface.starts_with('-')
                && interface.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                }),
            "gateway interface `{interface}` contains unsupported characters"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct IpPrefix {
    network: IpAddr,
    prefix: u8,
}

impl IpPrefix {
    pub(crate) const IPV4_DEFAULT: Self = Self {
        network: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
    };
    pub(crate) const IPV6_DEFAULT: Self = Self {
        network: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
    };

    pub(crate) fn address(self) -> IpAddr {
        self.network
    }

    fn contains(self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                u32::from(address) & ipv4_mask(self.prefix) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                u128::from(address) & ipv6_mask(self.prefix) == u128::from(network)
            }
            _ => false,
        }
    }
}

impl FromStr for IpPrefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
            None => (value, None),
        };
        let address = address.parse::<IpAddr>()?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map(str::parse).transpose()?.unwrap_or(max);
        ensure!(prefix <= max, "IP prefix exceeds {max}");
        let network = match address {
            IpAddr::V4(address) => {
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & ipv4_mask(prefix)))
            }
            IpAddr::V6(address) => {
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & ipv6_mask(prefix)))
            }
        };
        Ok(Self { network, prefix })
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_admission_gate_closes_without_reloading_the_profile() {
        let plan = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["mock-lan".into()],
                client_cidrs: vec!["192.0.2.0/24".into()],
            },
        )
        .unwrap();
        let enabled = Arc::new(AtomicBool::new(true));
        let mut policy = GatewayRuntimePolicy::for_test(plan, ["192.0.2.1".parse().unwrap()]);
        policy.managed_enabled = Some(enabled.clone());
        let source = "192.0.2.5:40000".parse().unwrap();
        let destination = "198.51.100.1:443".parse().unwrap();
        assert!(policy.authorize(source, destination, "mock-tun").is_ok());
        enabled.store(false, Ordering::Release);
        assert!(policy.authorize(source, destination, "mock-tun").is_err());
        assert!(!policy.effective_plan().forwarding_enabled);
        assert_eq!(
            policy.effective_plan().client_restriction,
            GatewayClientRestriction::Disabled
        );
        assert_eq!(
            policy
                .authorize("192.0.2.1:40000".parse().unwrap(), destination, "mock-tun")
                .unwrap(),
            GatewayClientScope::Local
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn hot_gateway_uses_only_the_attached_physical_interface_and_profile_scope() {
        let profile = profile("");
        let config = GatewayRuntimeConfig::new(GatewayConfig::default(), []);
        assert!(config.with_gateway_enabled(true).is_err());
        let config = config.with_helper_tun_plan(Some(EmbeddedTunPlan {
            schema_version: 1,
            mtu: 1500,
            ipv4_address: "198.18.0.1/15".into(),
            ipv6_address: None,
            physical_interface: "mock-lan".into(),
            dns_server: "198.18.0.2".into(),
            capture_plan: serde_json::to_value(CapturePlanReport::compile(&profile).plan).unwrap(),
        }));
        let next = config.with_gateway_enabled(true).unwrap();
        let plan = GatewayPlan::compile(&profile, &next.policy).unwrap();
        assert_eq!(plan.interfaces, ["mock-lan"]);
        assert_eq!(plan.client_restriction, GatewayClientRestriction::Lan);
        assert_eq!(plan.client_cidrs.len(), DEFAULT_LAN_CLIENT_CIDRS.len());
        assert!(!plan.ipv6_forwarding_enabled);
        assert!(
            !next
                .managed_enabled
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire)
        );
        next.enable_managed_gateway();
        assert!(next.managed_gateway_enabled());
        assert!(
            !config
                .managed_enabled
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire)
        );
        next.disable_managed_gateway();
        assert!(
            !next
                .managed_enabled
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire)
        );
        assert!(
            !GatewayPlan::compile(
                &profile,
                &config.with_gateway_enabled(false).unwrap().policy
            )
            .unwrap()
            .forwarding_enabled
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn desktop_gateway_rejects_forwarded_ipv6_and_preserves_local_ipv6() {
        let plan = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["mock-lan".into()],
                client_cidrs: vec!["2001:db8::/32".into()],
            },
        )
        .unwrap();
        assert!(!plan.ipv6_forwarding_enabled);
        let policy = GatewayRuntimePolicy::for_test(plan, ["2001:db8::1".parse().unwrap()]);
        let destination = "[2001:db8:1::1]:443".parse().unwrap();
        assert!(
            policy
                .authorize(
                    "[2001:db8::5]:40000".parse().unwrap(),
                    destination,
                    "mock-tun"
                )
                .unwrap_err()
                .to_string()
                .contains("ipv6-forwarding-not-supported")
        );
        assert_eq!(
            policy
                .authorize(
                    "[2001:db8::1]:40000".parse().unwrap(),
                    destination,
                    "mock-tun"
                )
                .unwrap(),
            GatewayClientScope::Local
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_gateway_rejects_loopback_and_tunnel_interfaces() {
        for interface in ["lo0", "utun0", "utun42"] {
            assert!(
                GatewayPlan::compile(
                    &profile(""),
                    &GatewayConfig {
                        interfaces: vec![interface.into()],
                        client_cidrs: Vec::new(),
                    }
                )
                .is_err()
            );
        }
    }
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

        let dual_stack = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec![
                    "2001:db8:1::42/64".into(),
                    "192.0.2.7/24".into(),
                    "2001:db8:1::/64".into(),
                ],
            },
        )
        .unwrap();
        assert_eq!(dual_stack.client_cidrs, ["192.0.2.0/24", "2001:db8:1::/64"]);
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
        assert_eq!(plan.client_cidrs, ["0.0.0.0/0", "::/0"]);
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

    #[cfg(windows)]
    #[test]
    fn windows_gateway_accepts_adapter_aliases() {
        for interface in ["Ethernet 9", "\u{4ee5}\u{592a}\u{7f51} 2"] {
            GatewayPlan::compile(
                &profile(""),
                &GatewayConfig {
                    interfaces: vec![interface.into()],
                    client_cidrs: Vec::new(),
                },
            )
            .unwrap();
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
        let policy =
            GatewayRuntimePolicy::for_test(plan, [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]);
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
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))],
        );
        let error = local_only
            .authorize("10.1.2.3:40000".parse().unwrap(), destination, "test")
            .unwrap_err();
        assert!(error.to_string().contains("forwarding-not-enabled"));
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    #[test]
    fn runtime_policy_admits_only_configured_ipv6_clients() {
        let plan = GatewayPlan::compile(
            &profile(""),
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["2001:db8:1::/64".into()],
            },
        )
        .unwrap();
        let policy = GatewayRuntimePolicy::for_test(plan, []);
        let destination = "[2001:db8:ffff::1]:443".parse().unwrap();
        assert_eq!(
            policy
                .authorize(
                    "[2001:db8:1::42]:40000".parse().unwrap(),
                    destination,
                    "test"
                )
                .unwrap(),
            GatewayClientScope::Forwarded
        );
        let error = policy
            .authorize(
                "[2001:db8:2::42]:40000".parse().unwrap(),
                destination,
                "test",
            )
            .unwrap_err();
        assert!(error.to_string().contains("source-cidr-not-allowed"));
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
    fn runtime_activation_flags_profiles_that_outgrow_the_attached_tun_plan() {
        let attached = profile("tun-excluded-routes=192.0.2.0/24");
        let config = GatewayRuntimeConfig::new(GatewayConfig::default(), []).with_helper_tun_plan(
            Some(EmbeddedTunPlan {
                schema_version: 1,
                mtu: 1500,
                ipv4_address: "198.18.0.1/15".into(),
                ipv6_address: None,
                physical_interface: "en0".into(),
                dns_server: "198.18.0.2".into(),
                capture_plan: serde_json::to_value(
                    crate::runtime::capture::CapturePlanReport::compile(&attached).plan,
                )
                .unwrap(),
            }),
        );
        let activate = |general: &str| GatewayRuntimePolicy::activate(&profile(general), &config);
        assert!(
            !activate("tun-excluded-routes=192.0.2.0/24")
                .unwrap()
                .capture_restart_required()
        );
        assert!(
            activate("tun-excluded-routes=192.0.2.0/24,198.51.100.0/24")
                .unwrap()
                .capture_restart_required()
        );
        assert!(activate("tun-included-routes=not-a-route").is_err());
        let plain = GatewayRuntimeConfig::new(GatewayConfig::default(), []);
        assert!(
            !GatewayRuntimePolicy::activate(&profile("bypass-tun=198.51.100.0/24"), &plain)
                .unwrap()
                .capture_restart_required()
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn managed_capture_ipv6_tracks_the_attached_plan_until_replaced() {
        let plain = GatewayRuntimeConfig::new(GatewayConfig::default(), []);
        let v4 = profile("ipv6-vif=off");
        let v6 = profile("ipv6-vif=always");
        for (active, edited, enabled) in [(&v4, &v6, false), (&v6, &v4, true)] {
            let tun = EmbeddedTunPlan::compile(active, "mock-lan".into()).unwrap();
            let config = plain.clone().with_helper_tun_plan(Some(tun));
            let policy = GatewayRuntimePolicy::activate(active, &config).unwrap();
            let plan = policy.effective_plan().with_runtime_status(None, None);
            assert_eq!(plan.capture_ipv6_enabled, Some(enabled));
            assert!(!plan.ipv6_forwarding_enabled);

            let reloaded = GatewayRuntimePolicy::activate(edited, &config).unwrap();
            assert!(reloaded.capture_restart_required());
            let status = reloaded.effective_plan().with_runtime_status(None, None);
            assert_eq!(status.capture_ipv6_enabled, Some(enabled));
        }
        let plain = GatewayRuntimePolicy::activate(&v6, &plain).unwrap();
        for startup in [None, Some(false), Some(true)] {
            let status = plain.effective_plan().with_runtime_status(startup, None);
            assert_eq!(status.capture_ipv6_enabled, startup);
        }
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
        assert!(forwarded.to_string().contains("forwarding-not-enabled"));
    }

    #[test]
    fn forwarding_sysctl_requires_the_enabled_value() {
        ensure_forwarding_enabled("1\n", "net.ipv4.ip_forward").unwrap();
        for value in ["0\n", "2\n", "enabled\n", ""] {
            let error = ensure_forwarding_enabled(value, "net.ipv4.ip_forward").unwrap_err();
            assert!(error.to_string().contains("net.ipv4.ip_forward=1"));
        }
    }

    #[test]
    fn reverse_path_filter_allows_off_or_loose_but_rejects_strict() {
        for value in ["0\n", "2\n"] {
            ensure_reverse_path_filter_compatible(value, "net.ipv4.conf.all.rp_filter").unwrap();
        }
        let strict = ensure_reverse_path_filter_compatible("1\n", "net.ipv4.conf.all.rp_filter")
            .unwrap_err();
        assert!(
            strict
                .to_string()
                .contains("set net.ipv4.conf.all.rp_filter=0 or 2")
        );
        assert!(parse_reverse_path_filter_mode("3\n", "net.ipv4.conf.all.rp_filter").is_err());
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
