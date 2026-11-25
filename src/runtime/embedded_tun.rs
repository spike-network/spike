//! Immutable host-owned TUN contract, prepared before changing system routes.
#[cfg(any(target_os = "macos", windows))]
use crate::profile::ParseOptions;
use crate::profile::Profile;
use crate::runtime::RuntimeDirectories;
use crate::runtime::capture::{CapturePlanReport, tun::TunDeviceConfig};
use crate::runtime::dns::{DnsConfig, DnsHijackRule};
use crate::runtime::general::GeneralSettings;
use crate::runtime::network::WINDOWS_TUN_ADAPTER;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Recovery guidance shown when the virtual network interface stops
/// accepting packets.
pub const TUN_STOPPED_RECOVERY: &str =
    "Turn enhanced mode off and on again; if it keeps happening, restart Spike.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        let general = GeneralSettings::from_profile(profile);
        let mut dns = DnsConfig::from_general(profile, &general);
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
        dns: &mut DnsConfig,
        general: &GeneralSettings,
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
        let rule = DnsHijackRule::Exact(stub);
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

/// Unix outlets are kernel interface names. Windows outlets are adapter
/// aliases, friendly names such as `Wi-Fi` or `Ethernet 2` that bind by alias.
fn valid_outlet(name: &str, windows: bool) -> bool {
    if windows {
        return !name.is_empty()
            && name.len() <= 63
            && name.trim() == name
            && !name.chars().any(char::is_control)
            && !name.eq_ignore_ascii_case(WINDOWS_TUN_ADAPTER);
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

pub async fn prepare_embedded_tun_plan(
    profile_path: &Path,
    directories: &RuntimeDirectories,
) -> Result<EmbeddedTunPlan> {
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (profile_path, directories);
        anyhow::bail!("helper TUN is supported only on macOS and Windows")
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        directories.validate_for_profile(profile_path)?;
        directories.prepare()?;
        let installed = directories.state_dir.join("modules");
        let profile = crate::runtime::provider::remote_include::load_profile_with_modules(
            profile_path,
            &ParseOptions {
                expand_includes: true,
                current_platform_only: true,
                ..Default::default()
            },
            &directories.cache_dir,
            Some(&installed),
        )
        .await?;
        let physical = crate::runtime::network::default_route_interface()
            .context("resolve physical outlet before preparing TUN")?;
        EmbeddedTunPlan::compile(&profile, physical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plan_rejects_a_tunnel_as_the_physical_outlet() {
        let plan = EmbeddedTunPlan {
            schema_version: 1,
            mtu: 1500,
            ipv4_address: "198.18.0.1/15".into(),
            ipv6_address: None,
            physical_interface: if cfg!(windows) {
                WINDOWS_TUN_ADAPTER
            } else {
                "utun0"
            }
            .into(),
            dns_server: "198.18.0.2".into(),
            capture_plan: Value::Null,
        };
        assert!(plan.device_config().is_err());
        for name in ["utun0", "lo0", "-en0", "Ethernet 2", ""] {
            assert!(!valid_outlet(name, false), "{name}");
        }
        assert!(valid_outlet("en0", false));
        for name in ["spike", " Wi-Fi", "Wi\nFi", "", &"x".repeat(64)] {
            assert!(!valid_outlet(name, true), "{name:?}");
        }
        for name in ["Wi-Fi", "Ethernet 2", "以太网", "utun0"] {
            assert!(valid_outlet(name, true), "{name}");
        }
    }
    #[test]
    fn system_dns_is_accepted_without_replacing_user_upstreams() {
        let plan = EmbeddedTunPlan {
            schema_version: 1,
            mtu: 1500,
            ipv4_address: "198.18.0.1/15".into(),
            ipv6_address: None,
            physical_interface: "en0".into(),
            dns_server: "198.18.0.2".into(),
            capture_plan: Value::Null,
        };
        let mut system = DnsConfig::default();
        plan.configure_dns(&mut system, &GeneralSettings::default())
            .unwrap();
        assert!(system.use_system_resolvers);
        let mut dns = DnsConfig {
            use_system_resolvers: false,
            servers: vec!["192.0.2.53:53".parse().unwrap()],
            ..Default::default()
        };
        plan.configure_dns(&mut dns, &GeneralSettings::default())
            .unwrap();
        assert!(
            dns.hijack_rules
                .contains(&DnsHijackRule::Exact("198.18.0.2:53".parse().unwrap()))
        );
        assert!(!dns.follow_outbound);
    }

    #[test]
    fn attached_plan_reports_profiles_that_change_capture_routes_or_ipv6() {
        let profile = |general: &str| {
            crate::profile::parse_str(
                &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
                &crate::profile::ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let active = profile("tun-excluded-routes=192.0.2.0/24");
        let plan = EmbeddedTunPlan {
            schema_version: 1,
            mtu: 1500,
            ipv4_address: "198.18.0.1/15".into(),
            ipv6_address: None,
            physical_interface: "en0".into(),
            dns_server: "198.18.0.2".into(),
            capture_plan: serde_json::to_value(CapturePlanReport::compile(&active).plan).unwrap(),
        };
        assert!(!plan.capture_changed(&active).unwrap());
        assert!(
            !plan
                .capture_changed(&profile("tun-excluded-routes=192.0.2.0/24\nloglevel=debug"))
                .unwrap()
        );
        for changed in [
            "tun-excluded-routes=192.0.2.0/24,198.51.100.0/24",
            "tun-excluded-routes=192.0.2.0/24\ntun-included-routes=203.0.113.0/24",
            "bypass-tun=198.51.100.0/24",
            "tun-excluded-routes=192.0.2.0/24\nipv6-vif=auto",
        ] {
            assert!(
                plan.capture_changed(&profile(changed)).unwrap(),
                "{changed}"
            );
        }
        let error = plan
            .capture_changed(&profile("tun-included-routes=not-a-route"))
            .unwrap_err();
        assert!(
            error.to_string().contains("invalid TUN capture plan"),
            "{error}"
        );
    }
}
