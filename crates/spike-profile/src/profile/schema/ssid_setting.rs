//! Compiled per-network declarations. Applying overrides is a runtime concern.

use crate::profile::{Diagnostic, Entry, Profile, Severity, SubnetExpression, SubnetNetwork};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsidSettingDefinition {
    pub expression: String,
    pub parameters: Vec<(String, String)>,
}

impl std::fmt::Debug for SsidSettingDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsidSettingDefinition")
            .field("expression_bytes", &self.expression.len())
            .field("parameters", &self.parameters.len())
            .finish()
    }
}

pub(in crate::profile) fn key_value(token: &str) -> Option<(&str, &str)> {
    let (key, value) = token.split_once('=')?;
    let key = key.trim();
    (!key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some((key, value.trim()))
}

fn split_expression(body: &str) -> Result<(&str, &str), String> {
    let mut quote = None;
    let mut escaped = false;
    for (offset, ch) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == '\\' && delimiter == '"' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
        } else if offset == 0 && matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch.is_ascii_whitespace() {
            let parameters = body[offset..].trim();
            if !parameters.is_empty() {
                return Ok((&body[..offset], parameters));
            }
            break;
        }
    }
    Err("Subnet setting requires a network expression and parameters".into())
}

fn validate_parameter(key: &str, value: &str) -> Result<(), String> {
    let decoded = crate::profile::rule_schema::unquote_token(value);
    let valid = match key.to_ascii_lowercase().as_str() {
        "suspend" | "cellular-mode" => matches!(decoded.as_str(), "true" | "false"),
        "cellular-fallback" => matches!(
            decoded.as_str(),
            "default" | "off" | "wifi-assist" | "hybrid"
        ),
        "tfo-behaviour" => matches!(
            decoded.as_str(),
            "auto" | "force-enabled" | "force-disabled"
        ),
        "dns-server" => crate::profile::rule_schema::split_rule_csv(value).is_ok_and(|tokens| {
            tokens.into_iter().all(|token| {
                let value = crate::profile::rule_schema::unquote_token(token);
                value == "system" || value.parse::<std::net::IpAddr>().is_ok()
            })
        }),
        "encrypted-dns-server" if decoded == "off" => true,
        "encrypted-dns-server" => {
            crate::profile::rule_schema::split_rule_csv(value).is_ok_and(|tokens| {
                tokens.into_iter().all(|token| {
                    url::Url::parse(&crate::profile::rule_schema::unquote_token(token)).is_ok_and(
                        |url| {
                            matches!(url.scheme(), "https" | "h3" | "quic" | "tls" | "tcp")
                                && url.host_str().is_some()
                                && (url.scheme() != "tcp"
                                    || (matches!(url.path(), "" | "/")
                                        && url.query().is_none()
                                        && url.fragment().is_none()))
                        },
                    )
                })
            })
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err("Invalid subnet setting parameter".into())
    }
}

pub fn parse_ssid_setting_definition(body: &str) -> Result<SsidSettingDefinition, String> {
    if body.is_empty() || body.trim() != body || body.contains(['\r', '\n', '\0']) {
        return Err("Invalid subnet setting declaration".into());
    }
    let (expression, fields) = split_expression(body)?;
    let expression = crate::profile::rule_schema::unquote_token(expression);
    if !crate::profile::group_schema::valid_subnet_expression(&expression)
        && expression.parse::<std::net::IpAddr>().is_err()
        && crate::profile::normalize_mac_address(&expression).is_none()
    {
        return Err("Invalid subnet setting network expression".into());
    }
    let mut parameters: Vec<(String, String)> = Vec::new();
    for token in crate::profile::rule_schema::split_rule_csv(fields)
        .map_err(|_| "Invalid subnet setting parameters")?
    {
        if let Some((key, value)) = key_value(token) {
            parameters.push((key.to_string(), value.to_string()));
        } else if let Some((_, value)) = parameters.last_mut() {
            value.push_str(", ");
            value.push_str(token);
        } else {
            return Err("Invalid subnet setting parameters".into());
        }
    }
    for (key, value) in &parameters {
        validate_parameter(key, value)?;
    }
    Ok(SsidSettingDefinition {
        expression,
        parameters,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TfoBehaviour {
    Auto,
    ForceEnabled,
    ForceDisabled,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SsidSettingOverrides {
    pub suspend: Option<bool>,
    pub dns_servers: Option<Vec<String>>,
    /// None inherits global settings; an empty list explicitly disables them.
    pub encrypted_dns_servers: Option<Vec<String>>,
    pub tfo_behaviour: Option<TfoBehaviour>,
    /// Metered network mode requested while this network is current.
    pub cellular_mode: Option<bool>,
}

impl std::fmt::Debug for SsidSettingOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsidSettingOverrides")
            .field("suspend", &self.suspend)
            .field("dns_servers", &self.dns_servers.as_ref().map(Vec::len))
            .field(
                "encrypted_dns_servers",
                &self.encrypted_dns_servers.as_ref().map(Vec::len),
            )
            .field("tfo_behaviour", &self.tfo_behaviour)
            .field("cellular_mode", &self.cellular_mode)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SsidSetting {
    pub expression: String,
    pub overrides: SsidSettingOverrides,
    matcher: SubnetExpression,
}

impl std::fmt::Debug for SsidSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsidSetting")
            .field("expression_bytes", &self.expression.len())
            .field("overrides", &self.overrides)
            .finish()
    }
}

impl SsidSetting {
    pub fn parse(body: &str) -> Result<Self, String> {
        let definition = parse_ssid_setting_definition(body)?;
        let expression = definition.expression;
        // Legacy bare IPv6/MAC literals contain colons, but are not prefixes.
        let matcher = if expression.parse::<std::net::IpAddr>().is_ok()
            || crate::profile::normalize_mac_address(&expression).is_some()
        {
            SubnetExpression::Bare(expression.clone())
        } else {
            SubnetExpression::parse(&expression)
                .map_err(|_| "Invalid subnet setting network expression")?
        };
        let mut overrides = SsidSettingOverrides::default();
        for (key, value) in definition.parameters {
            let decoded = crate::profile::rule_schema::unquote_token(&value);
            match key.to_ascii_lowercase().as_str() {
                "suspend" => overrides.suspend = Some(decoded == "true"),
                "cellular-mode" => overrides.cellular_mode = Some(decoded == "true"),
                "dns-server" => overrides.dns_servers = Some(server_list(&value)?),
                "encrypted-dns-server" => {
                    overrides.encrypted_dns_servers = Some(if decoded == "off" {
                        Vec::new()
                    } else {
                        server_list(&value)?
                    });
                }
                "tfo-behaviour" => {
                    overrides.tfo_behaviour = Some(match decoded.as_str() {
                        "auto" => TfoBehaviour::Auto,
                        "force-enabled" => TfoBehaviour::ForceEnabled,
                        "force-disabled" => TfoBehaviour::ForceDisabled,
                        _ => return Err("Invalid subnet setting parameter".into()),
                    });
                }
                // Platform-only and future fields remain in the original Profile.
                _ => {}
            }
        }
        Ok(Self {
            expression,
            matcher,
            overrides,
        })
    }

    pub fn matches(&self, network: &SubnetNetwork) -> bool {
        self.matcher.matches(network)
    }
}

fn server_list(value: &str) -> Result<Vec<String>, String> {
    crate::profile::rule_schema::split_rule_csv(value)
        .map(|values| {
            values
                .into_iter()
                .map(crate::profile::rule_schema::unquote_token)
                .collect()
        })
        .map_err(|_| "Invalid subnet setting parameter".into())
}

#[derive(Debug, Clone, Default)]
pub struct SsidSettings(Vec<SsidSetting>);

impl SsidSettings {
    pub fn from_profile(profile: &Profile) -> Result<Self, String> {
        profile
            .sections_named("SSID Setting")
            .flat_map(|section| &section.entries)
            .filter_map(|entry| match entry {
                Entry::List { value, .. } => Some(SsidSetting::parse(value)),
                _ => None,
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn first_match(&self, network: &SubnetNetwork) -> Option<(usize, &SsidSetting)> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, setting)| setting.matches(network))
    }
}

pub(in crate::profile) fn validate_ssid_settings(profile: &Profile) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut suspending = 0usize;
    for entry in profile
        .sections_named("SSID Setting")
        .flat_map(|section| &section.entries)
    {
        // Commented-out and disabled lines are not list entries.
        let Entry::List { value, .. } = entry else {
            continue;
        };
        match SsidSetting::parse(value) {
            Ok(setting) => suspending += usize::from(setting.overrides.suspend == Some(true)),
            Err(message) => diagnostics.push(Diagnostic {
                severity: Severity::Error,
                message,
                line: Some(entry.line()),
                file: entry.file().cloned(),
                section: Some("SSID Setting".into()),
            }),
        }
    }
    if suspending > 0
        && let Some((line, file)) = include_all_networks_line(profile)
    {
        let entries = if suspending == 1 { "entry" } else { "entries" };
        diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            message: format!(
                "include-all-networks=true while {suspending} [SSID Setting] {entries} \
                 set suspend=true; the system may block traffic on those networks \
                 while capture is suspended. Remove suspend=true or turn off \
                 include-all-networks"
            ),
            line: Some(line),
            file,
            section: Some("General".into()),
        });
    }
    diagnostics
}

/// Line of an effective `include-all-networks = true`, if any.
fn include_all_networks_line(profile: &Profile) -> Option<(usize, Option<std::path::PathBuf>)> {
    let entry = profile
        .sections_named("General")
        .flat_map(|section| section.entries.iter())
        .filter(|entry| {
            matches!(entry, Entry::KeyValue { key, .. }
                if key.eq_ignore_ascii_case("include-all-networks"))
        })
        .last()?;
    let Entry::KeyValue { value, .. } = entry else {
        return None;
    };
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "on" | "1"
    )
    .then(|| (entry.line(), entry.file().cloned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, SubnetNetworkType, ValidateOptions, parse_str, validate};

    fn suspend_warnings(text: &str) -> Vec<String> {
        let profile = parse_str(text, &ParseOptions::default()).unwrap();
        validate(&profile, &ValidateOptions::default())
            .diagnostics
            .into_iter()
            .filter(|d| d.message.starts_with("include-all-networks=true"))
            .map(|d| d.message)
            .collect()
    }

    #[test]
    fn include_all_networks_warning_counts_only_active_suspend_settings() {
        let warnings = suspend_warnings(
            "[General]\ninclude-all-networks = true\n[SSID Setting]\n\
             SSID:Mock-A suspend=true\n# SSID:Mock-B suspend=true\n\
             // SSID:Mock-C suspend=true\nSSID:Mock-D suspend=false\n\
             SSID:Mock-E dns-server=192.0.2.53\n",
        );
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].contains(" 1 [SSID Setting] entry "),
            "{warnings:?}"
        );

        assert!(
            suspend_warnings(
                "[General]\ninclude-all-networks = true\n[SSID Setting]\n\
                 # SSID:Mock-A suspend=true\nSSID:Mock-B suspend=false\n"
            )
            .is_empty()
        );
        assert!(
            suspend_warnings(
                "[General]\ninclude-all-networks = true\ninclude-all-networks = false\n\
                 [SSID Setting]\nSSID:Mock-A suspend=true\n"
            )
            .is_empty()
        );
        assert_eq!(
            suspend_warnings(
                "[General]\nloglevel = info\n\
                 [General]\ninclude-all-networks = true\n\
                 [SSID Setting]\nSSID:Mock-A suspend=true\n"
            )
            .len(),
            1
        );
        assert!(
            suspend_warnings(
                "[General]\ninclude-all-networks = true\n\
                 [General]\ninclude-all-networks = false\n\
                 [SSID Setting]\nSSID:Mock-A suspend=true\n"
            )
            .is_empty()
        );
    }

    fn wifi() -> SubnetNetwork {
        SubnetNetwork {
            ssid: Some("Mock Office".into()),
            bssid: Some("AA:BB:CC:DD:EE:FF".into()),
            routers: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            network_type: Some(SubnetNetworkType::Wifi),
            ..Default::default()
        }
    }

    #[test]
    fn first_match_does_not_merge_later_rows_or_evaluate_platform_markers() {
        let profile = parse_str(
            "[SSID Setting]\n\"SSID:Mock *\" suspend=false #!IOS-ONLY\n\
             TYPE:WIFI suspend=true,dns-server=192.0.2.53\n\
             [SSID Setting]\nTYPE:WIFI encrypted-dns-server=off #!REQUIREMENT CORE_VERSION>=99999\n\
             [Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let settings = SsidSettings::from_profile(&profile).unwrap();
        let (index, matched) = settings.first_match(&wifi()).unwrap();
        assert_eq!(index, 0);
        assert_eq!(matched.expression, "SSID:Mock *");
        assert_eq!(matched.overrides.suspend, Some(false));
        assert_eq!(matched.overrides.dns_servers, None);
        assert_eq!(matched.overrides.encrypted_dns_servers, None);
        let mut other = wifi();
        other.ssid = Some("Other".into());
        assert_eq!(settings.first_match(&other).unwrap().0, 1);
        assert!(settings.first_match(&SubnetNetwork::default()).is_none());
    }

    #[test]
    fn typed_overrides_preserve_inheritance_off_lists_and_last_parameter() {
        let setting = SsidSetting::parse(
            "TYPE:WIFI suspend=true,SUSPEND=false,dns-server=192.0.2.53,system,2001:db8::53,encrypted-dns-server=https://dns.example.test/query,tls://dns.example.test,encrypted-dns-server=\"off\",tfo-behaviour=force-enabled,TFO-BEHAVIOUR=auto,cellular-mode=true,cellular-fallback=hybrid,future=retained",
        )
        .unwrap();
        assert_eq!(setting.overrides.suspend, Some(false));
        assert_eq!(
            setting.overrides.dns_servers,
            Some(vec![
                "192.0.2.53".into(),
                "system".into(),
                "2001:db8::53".into()
            ])
        );
        assert_eq!(setting.overrides.encrypted_dns_servers, Some(vec![]));
        assert_eq!(setting.overrides.tfo_behaviour, Some(TfoBehaviour::Auto));
        assert_eq!(setting.overrides.cellular_mode, Some(true));
        let setting = SsidSetting::parse("TYPE:WIFI dns-server=system").unwrap();
        assert_eq!(setting.overrides.encrypted_dns_servers, None);
        assert_eq!(setting.overrides.cellular_mode, None);
        let setting =
            SsidSetting::parse("TYPE:WIFI cellular-mode=true,CELLULAR-MODE=false").unwrap();
        assert_eq!(setting.overrides.cellular_mode, Some(false));
        let setting = SsidSetting::parse(
            "TYPE:WIFI encrypted-dns-server=https://dns.example.test/query,tls://dns.example.test,tfo-behaviour=force-disabled",
        ).unwrap();
        assert_eq!(
            setting
                .overrides
                .encrypted_dns_servers
                .as_ref()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(setting.overrides.dns_servers, None);
        assert_eq!(
            setting.overrides.tfo_behaviour,
            Some(TfoBehaviour::ForceDisabled)
        );
    }

    #[test]
    fn settings_use_the_same_subnet_matching_as_rules_and_groups() {
        for (expression, expected) in [
            ("\"SSID:Mock O?fice\"", true),
            ("\"SSID:mock *\"", false),
            ("BSSID:aa:bb:*", true),
            ("ROUTER:192.0.2.1", true),
            ("ROUTER:2001:db8::1", true),
            ("TYPE:WIFI", true),
            ("TYPE:WIRED", false),
            ("192.0.2.1", true),
            ("2001:db8::1", true),
            ("aa:bb:cc:dd:ee:ff", true),
        ] {
            let setting = SsidSetting::parse(&format!("{expression} suspend=true")).unwrap();
            assert_eq!(setting.matches(&wifi()), expected, "{expression}");
        }
        let setting = SsidSetting::parse("MCCMNC:310260 suspend=true").unwrap();
        let mut network = wifi();
        network.mccmnc = Some("310260".into());
        assert!(!setting.matches(&network));
        network.network_type = Some(SubnetNetworkType::Cellular);
        assert!(setting.matches(&network));
    }

    #[test]
    fn invalid_rows_are_validation_errors_without_exposing_private_values() {
        for body in [
            "TYPE:UNKNOWN suspend=true",
            "SSID:Mock suspend=mock-secret",
            "SSID:Mock dns-server=mock-secret",
            "SSID:Mock encrypted-dns-server=http://mock-secret.example.test/private",
            "SSID:Mock tfo-behaviour=mock-secret",
            "SSID:Mock cellular-mode=mock-secret",
            "SSID:Mock cellular-fallback=mock-secret",
        ] {
            let source = format!("[SSID Setting]\n{body}\n[Rule]\nFINAL,DIRECT\n");
            let profile = parse_str(&source, &ParseOptions::default()).unwrap();
            assert!(SsidSettings::from_profile(&profile).is_err());
            let report = validate(&profile, &ValidateOptions::default());
            let diagnostic = report
                .diagnostics
                .iter()
                .find(|d| d.section.as_deref() == Some("SSID Setting"))
                .unwrap();
            assert_eq!(diagnostic.severity, Severity::Error);
            assert_eq!(diagnostic.line, Some(2));
            assert!(!diagnostic.message.contains("mock-secret"));
        }
    }

    #[test]
    fn debug_output_does_not_include_network_names_or_dns_endpoint_secrets() {
        let setting = SsidSetting::parse(
            "SSID:mock-secret encrypted-dns-server=https://dns.example.test/private?key=mock-secret",
        ).unwrap();
        let debug = format!("{setting:?}");
        assert!(!debug.contains("mock-secret"));
        assert!(!debug.contains("dns.example.test"));
    }

    #[test]
    fn includes_keep_first_match_order_and_errors_keep_the_physical_source() {
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-ssid-settings-{:032x}",
            rand::random::<u128>()
        )));
        std::fs::create_dir(&fixture.0).unwrap();
        let root = fixture.0.join("Profile.conf");
        let child = fixture.0.join("Extra.dconf");
        std::fs::write(&root, "[SSID Setting]\nTYPE:WIRED suspend=false\n#!include Extra.dconf #!IOS-ONLY\nTYPE:WIFI suspend=true\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(
            &child,
            "[SSID Setting]\nTYPE:WIFI encrypted-dns-server=off\n",
        )
        .unwrap();
        let profile = crate::profile::parse_file(&root, &ParseOptions::default()).unwrap();
        let settings = SsidSettings::from_profile(&profile).unwrap();
        let (index, setting) = settings.first_match(&wifi()).unwrap();
        assert_eq!(index, 1);
        assert_eq!(setting.overrides.encrypted_dns_servers, Some(vec![]));
        assert_eq!(setting.overrides.suspend, None);
        assert!(validate(&profile, &ValidateOptions::default()).ok());
        std::fs::write(&child, "[SSID Setting]\nTYPE:WIFI suspend=mock-secret\n").unwrap();
        let profile = crate::profile::parse_file(&root, &ParseOptions::default()).unwrap();
        let report = validate(&profile, &ValidateOptions::default());
        let error = report
            .diagnostics
            .iter()
            .find(|d| d.section.as_deref() == Some("SSID Setting"))
            .unwrap();
        assert_eq!(error.file.as_deref(), Some(child.as_path()));
        assert_eq!(error.line, Some(2));
        assert!(!error.message.contains("mock-secret"));
    }
}
