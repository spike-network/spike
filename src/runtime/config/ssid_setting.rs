//! Per-network settings bound to an immutable runtime snapshot.

use crate::profile::{Profile, SsidSetting, SsidSettings, SubnetNetwork, TfoBehaviour};
use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub(crate) struct ResolvedNetworkSetting {
    index: usize,
    setting: SsidSetting,
}

impl ResolvedNetworkSetting {
    pub(crate) fn from_profile(
        profile: &Profile,
        network: Option<&SubnetNetwork>,
    ) -> Result<Option<Self>> {
        let settings = SsidSettings::from_profile(profile)
            .map_err(anyhow::Error::msg)
            .context("parse [SSID Setting]")?;
        if profile.first_section("SSID Setting").is_none() {
            return Ok(None);
        }
        let captured;
        let network = match network {
            Some(network) => network,
            None => {
                captured = super::network::current();
                &captured
            }
        };
        Ok(settings.first_match(network).map(|(index, setting)| Self {
            index,
            setting: setting.clone(),
        }))
    }

    pub(crate) fn status(&self) -> crate::runtime::ControlNetworkSetting {
        let overrides = &self.setting.overrides;
        crate::runtime::ControlNetworkSetting {
            index: self.index,
            expression: self.setting.expression.clone(),
            dns_servers_overridden: overrides.dns_servers.is_some(),
            encrypted_dns_servers_overridden: overrides.encrypted_dns_servers.is_some(),
            suspend_requested: overrides.suspend,
            tfo_behaviour: overrides.tfo_behaviour.map(tfo_name).map(str::to_owned),
            cellular_mode_requested: overrides.cellular_mode,
        }
    }

    pub(crate) fn overrides(&self) -> &crate::profile::SsidSettingOverrides {
        &self.setting.overrides
    }

    pub(crate) fn requests_metered_mode(&self) -> bool {
        self.setting.overrides.cellular_mode == Some(true)
    }

    pub(crate) fn fingerprint(&self) -> Result<blake3::Hash> {
        let overrides = &self.setting.overrides;
        let value = serde_json::json!({
            "index": self.index,
            "expression": self.setting.expression,
            "suspend": overrides.suspend,
            "dns": overrides.dns_servers,
            "encrypted_dns": overrides.encrypted_dns_servers,
            "tfo": overrides.tfo_behaviour.map(tfo_name),
            "cellular": overrides.cellular_mode,
        });
        Ok(blake3::hash(&serde_json::to_vec(&value)?))
    }
}

fn tfo_name(behaviour: TfoBehaviour) -> &'static str {
    match behaviour {
        TfoBehaviour::Auto => "auto",
        TfoBehaviour::ForceEnabled => "force-enabled",
        TfoBehaviour::ForceDisabled => "force-disabled",
    }
}

pub(crate) fn tfo_override(behaviour: Option<TfoBehaviour>) -> Option<bool> {
    match behaviour {
        None | Some(TfoBehaviour::Auto) => None,
        Some(TfoBehaviour::ForceEnabled) => Some(true),
        Some(TfoBehaviour::ForceDisabled) => Some(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tfo_override_distinguishes_forced_values_from_auto_and_absence() {
        assert_eq!(tfo_override(None), None);
        assert_eq!(tfo_override(Some(TfoBehaviour::Auto)), None);
        assert_eq!(tfo_override(Some(TfoBehaviour::ForceEnabled)), Some(true));
        assert_eq!(tfo_override(Some(TfoBehaviour::ForceDisabled)), Some(false));
    }

    #[test]
    fn selected_status_and_fingerprint_are_bound_to_the_supplied_network() {
        let profile = crate::profile::parse_str(
            "[SSID Setting]\nSSID:Mock-A dns-server=192.0.2.53,suspend=true,tfo-behaviour=force-disabled\nSSID:Mock-B encrypted-dns-server=off\n[Rule]\nFINAL,DIRECT\n",
            &Default::default(),
        ).unwrap();
        let first = ResolvedNetworkSetting::from_profile(
            &profile,
            Some(&SubnetNetwork {
                ssid: Some("Mock-A".into()),
                ..Default::default()
            }),
        )
        .unwrap()
        .unwrap();
        let second = ResolvedNetworkSetting::from_profile(
            &profile,
            Some(&SubnetNetwork {
                ssid: Some("Mock-B".into()),
                ..Default::default()
            }),
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.status().index, 0);
        assert_eq!(first.status().suspend_requested, Some(true));
        assert_eq!(
            first.status().tfo_behaviour.as_deref(),
            Some("force-disabled")
        );
        assert!(first.status().dns_servers_overridden);
        assert!(!first.status().encrypted_dns_servers_overridden);
        assert_eq!(second.status().index, 1);
        assert!(second.status().encrypted_dns_servers_overridden);
        assert_ne!(first.fingerprint().unwrap(), second.fingerprint().unwrap());
        assert!(
            ResolvedNetworkSetting::from_profile(&profile, Some(&SubnetNetwork::default()))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn endpoint_changes_have_distinct_bindings_but_do_not_expose_private_values() {
        let source = "[SSID Setting]\nSSID:Mock encrypted-dns-server=https://dns.example.test/query?key=mock-secret-a\n[Rule]\nFINAL,DIRECT\n";
        let network = SubnetNetwork {
            ssid: Some("Mock".into()),
            ..Default::default()
        };
        let build = |source: &str| {
            let profile = crate::profile::parse_str(source, &Default::default()).unwrap();
            ResolvedNetworkSetting::from_profile(&profile, Some(&network))
                .unwrap()
                .unwrap()
        };
        let first = build(source);
        let second = build(&source.replace("mock-secret-a", "mock-secret-b"));
        assert_ne!(first.fingerprint().unwrap(), second.fingerprint().unwrap());
        let status = serde_json::to_string(&first.status()).unwrap();
        assert!(!status.contains("mock-secret"));
        assert!(!format!("{first:?}").contains("mock-secret"));
    }
}
