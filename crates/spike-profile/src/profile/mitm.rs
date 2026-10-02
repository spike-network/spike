//! Shared extraction of MITM declarations. Conditions remain unevaluated.

use super::{Entry, Profile};
use serde::Serialize;

// Contains private CA data; deliberately does not implement Debug.
#[derive(Clone, Serialize)]
pub struct MitmProfileSettings {
    pub enabled: bool,
    pub hostname: Option<String>,
    pub hostname_disabled: Option<String>,
    pub client_source_address: Option<String>,
    pub skip_server_cert_verify: bool,
    pub auto_quic_block: bool,
    pub h2: bool,
    pub ca_p12: Option<String>,
    pub ca_passphrase: Option<String>,
    pub ca_keystore_name: Option<String>,
}

impl MitmProfileSettings {
    pub fn from_profile(profile: &Profile) -> Option<Self> {
        let section = profile.first_section("MITM")?;
        let mut settings = Self {
            enabled: true,
            hostname: None,
            hostname_disabled: None,
            client_source_address: None,
            skip_server_cert_verify: false,
            auto_quic_block: true,
            h2: false,
            ca_p12: None,
            ca_passphrase: None,
            ca_keystore_name: None,
        };
        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "enabled" => settings.enabled = boolean(value).unwrap_or(true),
                "hostname" => settings.hostname = Some(value.clone()),
                "hostname-disabled" => settings.hostname_disabled = Some(value.clone()),
                "client-source-address" => settings.client_source_address = Some(value.clone()),
                "skip-server-cert-verify" => {
                    settings.skip_server_cert_verify = boolean(value).unwrap_or(false)
                }
                "auto-quic-block" => settings.auto_quic_block = boolean(value).unwrap_or(true),
                "h2" => settings.h2 = boolean(value).unwrap_or(false),
                "ca-p12" => settings.ca_p12 = Some(value.clone()),
                "ca-passphrase" => settings.ca_passphrase = Some(value.clone()),
                "ca-keystore-name" => settings.ca_keystore_name = Some(value.clone()),
                _ => {}
            }
        }
        Some(settings)
    }
}

fn boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Some(true),
        "false" | "0" | "off" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn extraction_keeps_first_section_last_values_defaults_and_conditions() {
        let source = "[MITM]\r\nenabled = NO\r\nh2 = yes # comment\r\nH2 = off #!MACOS-ONLY\r\nhostname = *.example.test,api.example.test // keep\r\nhostname-disabled = api.example.test\r\nca-passphrase = mock-secret\r\n[MITM]\r\nenabled = true\r\nh2 = true\r\n";
        let profile = parse_str(source, &ParseOptions::default()).unwrap();
        let settings = MitmProfileSettings::from_profile(&profile).unwrap();
        assert!(!settings.enabled);
        assert!(!settings.h2);
        assert!(settings.auto_quic_block);
        assert!(!settings.skip_server_cert_verify);
        assert_eq!(
            settings.hostname.as_deref(),
            Some("*.example.test,api.example.test")
        );
        assert_eq!(
            settings.hostname_disabled.as_deref(),
            Some("api.example.test")
        );
        assert_eq!(settings.ca_passphrase.as_deref(), Some("mock-secret"));
        assert!(settings.client_source_address.is_none());
    }

    #[test]
    fn extraction_preserves_absent_and_empty_ca_and_client_fields() {
        let profile = parse_str("[Rule]\nFINAL,DIRECT", &ParseOptions::default()).unwrap();
        assert!(MitmProfileSettings::from_profile(&profile).is_none());
        let profile = parse_str(
            "[MITM]\nh2 = invalid\nclient-source-address =\nca-keystore-name = mock-ca\nca-p12 =\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let settings = MitmProfileSettings::from_profile(&profile).unwrap();
        assert!(!settings.h2);
        assert!(settings.enabled);
        assert_eq!(settings.client_source_address.as_deref(), Some(""));
        assert_eq!(settings.ca_p12.as_deref(), Some(""));
        assert_eq!(settings.ca_keystore_name.as_deref(), Some("mock-ca"));
    }
}
