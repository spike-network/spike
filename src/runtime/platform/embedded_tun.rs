//! Immutable host-owned TUN contract, prepared before changing system routes.
#[cfg(any(target_os = "macos", windows))]
use crate::profile::ParseOptions;
use crate::runtime::RuntimeDirectories;
#[cfg(any(target_os = "macos", windows))]
use anyhow::Context;
use anyhow::Result;
use std::path::Path;

/// Recovery guidance shown when the virtual network interface stops
/// accepting packets.
pub const TUN_STOPPED_RECOVERY: &str =
    "Turn enhanced mode off and on again; if it keeps happening, restart Spike.";

pub use crate::runtime::capture::gateway::EmbeddedTunPlan;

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
                yaml_config: true,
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
    use crate::runtime::capture::CapturePlanReport;
    use crate::runtime::capture::gateway::valid_outlet;
    use crate::runtime::dns::{DnsConfig, DnsHijackRule};
    use crate::runtime::general::GeneralSettings;
    use crate::runtime::network::WINDOWS_TUN_ADAPTER;
    use serde_json::Value;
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
