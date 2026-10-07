//! Source-only service feedback for configuration editors; never starts a listener.

use crate::profile::{
    Entry, ParseOptions, Profile, check_general_value, lookup_general_key, parse_str,
};
use crate::runtime::general::{ControllerAccess, GeneralSettings, parse_bool};
use crate::runtime::listen::{ListenPlan, ListenerOverrides};
use serde::Serialize;
use std::collections::BTreeSet;

/// Keep editor normalization from moving listeners supplied by the host.
pub fn migrate_general_proxy_listeners_for_editor(
    source: &str,
    mixed_port_override: Option<u16>,
) -> Result<String, String> {
    let candidate = crate::profile::migrate_general_proxy_listeners(source)?;
    if candidate == source {
        return Ok(candidate);
    }
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let original = parse_str(source, &options).map_err(|error| error.to_string())?;
    let updated = parse_str(&candidate, &options).map_err(|error| error.to_string())?;
    let overrides = ListenerOverrides {
        mixed_port: mixed_port_override,
        disable_default_mixed_listener: true,
        ..Default::default()
    };
    let before = ListenPlan::from_profile_and_startup(&original, &overrides);
    let after = ListenPlan::from_profile_and_startup(&updated, &overrides);
    if before.data_addrs() != after.data_addrs() || before.api_addr() != after.api_addr() {
        Ok(source.to_string())
    } else {
        Ok(candidate)
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeneralServicePreviewState {
    Ready,
    NeedsSources,
    NeedsDeclarations,
    InvalidValues,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeneralServiceNotice {
    HttpApiOverridesController,
    DashboardNeedsListener,
    TlsNeedsListener,
    PublicProxyNeedsAccessGuard,
}

#[derive(Debug, Serialize)]
pub struct GeneralServicePreview {
    pub state: GeneralServicePreviewState,
    pub listener_source: Option<&'static str>,
    pub notices: Vec<GeneralServiceNotice>,
}

/// Describe only unambiguous declarations in the supplied physical source.
/// Includes, repeated sections/keys and requirements need complete namespace
/// review. Runtime overrides, installed modules and application assets are not
/// represented by this preview; publication still requires full validation.
pub fn preview_general_services(profile: &Profile) -> GeneralServicePreview {
    const CONTROL_KEYS: [&str; 4] = [
        "http-api",
        "external-controller-access",
        "http-api-tls",
        "http-api-web-dashboard",
    ];
    const PROXY_KEYS: [&str; 16] = [
        "interface",
        "socks-interface",
        "http-listen",
        "socks5-listen",
        "mixed-port",
        "port",
        "http-port",
        "http-listen-port",
        "socks-port",
        "socks5-port",
        "socks-listen-port",
        "proxy-restricted-to-lan",
        "allow-wifi-access",
        "wifi-access-http-port",
        "wifi-access-socks5-port",
        "wifi-access-http-auth",
    ];
    let mut preview = GeneralServicePreview {
        state: GeneralServicePreviewState::Ready,
        listener_source: None,
        notices: Vec::new(),
    };
    let sections = profile
        .sections
        .iter()
        .filter(|section| section.name == "General");
    let mut seen = BTreeSet::new();
    let mut count = 0;
    let mut settings = GeneralSettings::default();
    for section in sections {
        count += 1;
        for entry in &section.entries {
            if matches!(entry, Entry::Include { .. }) {
                preview.state = GeneralServicePreviewState::NeedsSources;
                return preview;
            }
            let Entry::KeyValue {
                key,
                value,
                requirement,
                ..
            } = entry
            else {
                continue;
            };
            let key = key.to_ascii_lowercase();
            if !CONTROL_KEYS.contains(&key.as_str()) && !PROXY_KEYS.contains(&key.as_str()) {
                continue;
            }
            if requirement.is_some() || !seen.insert(key.clone()) {
                preview.state = GeneralServicePreviewState::NeedsDeclarations;
                return preview;
            }
            let value = value.trim();
            if PROXY_KEYS.contains(&key.as_str()) {
                let spec = lookup_general_key(&key).expect("proxy preview key is registered");
                if check_general_value(spec, value).is_some() {
                    preview.state = GeneralServicePreviewState::InvalidValues;
                    return preview;
                }
                continue;
            }
            match key.as_str() {
                "http-api" | "external-controller-access" => {
                    let access = ControllerAccess::parse(value);
                    if access.is_none() && !value.is_empty() {
                        preview.state = GeneralServicePreviewState::InvalidValues;
                        return preview;
                    }
                    if key == "http-api" {
                        settings.http_api = access;
                    } else {
                        settings.external_controller = access;
                    }
                }
                "http-api-tls" | "http-api-web-dashboard" => {
                    let Some(enabled) = parse_bool(value) else {
                        preview.state = GeneralServicePreviewState::InvalidValues;
                        return preview;
                    };
                    if key == "http-api-tls" {
                        settings.http_api_tls = enabled;
                    } else {
                        settings.http_api_web_dashboard = enabled;
                    }
                }
                _ => unreachable!(),
            }
        }
    }
    if count > 1 {
        preview.state = GeneralServicePreviewState::NeedsDeclarations;
        return preview;
    }
    let plan = ListenPlan::from_profile_and_startup(
        profile,
        &ListenerOverrides {
            disable_default_mixed_listener: true,
            ..Default::default()
        },
    );
    if plan.validate_data_addresses().is_err() {
        preview.state = GeneralServicePreviewState::InvalidValues;
        return preview;
    }
    preview.listener_source = settings.controller_source();
    if settings.http_api.is_some() && settings.external_controller.is_some() {
        preview
            .notices
            .push(GeneralServiceNotice::HttpApiOverridesController);
    }
    if settings.controller().is_none() {
        if settings.http_api_web_dashboard {
            preview
                .notices
                .push(GeneralServiceNotice::DashboardNeedsListener);
        }
        if settings.http_api_tls {
            preview.notices.push(GeneralServiceNotice::TlsNeedsListener);
        }
    }
    if !plan
        .security_report(
            false,
            GeneralSettings::from_profile(profile).proxy_restricted_to_lan,
        )
        .unrestricted_public_data
        .is_empty()
    {
        preview
            .notices
            .push(GeneralServiceNotice::PublicProxyNeedsAccessGuard);
    }
    preview
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn preview(source: &str) -> GeneralServicePreview {
        preview_general_services(
            &parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
    }

    #[test]
    fn public_proxy_feedback_uses_listener_security_without_startup_overrides() {
        for declarations in [
            "http-listen=0.0.0.0:18080",
            "socks5-listen=[::]:18081",
            "interface=0.0.0.0\nport=18080",
            "socks-interface=::\nsocks-port=18081",
            "http-listen=127.0.0.1:18080,[::]:18081",
            "http-listen=0.0.0.0:18080\nhttp-port=18082",
            "http-listen=0.0.0.0:18080\nmixed-port=18082",
        ] {
            for restricted in [false, true] {
                let result = preview(&format!(
                    "[General]\n{declarations}\nproxy-restricted-to-lan={restricted}\n"
                ));
                assert_eq!(result.state, GeneralServicePreviewState::Ready);
                assert_eq!(
                    result
                        .notices
                        .contains(&GeneralServiceNotice::PublicProxyNeedsAccessGuard),
                    !restricted
                );
            }
        }
        for declarations in [
            "",
            "http-listen=127.0.0.1:18080",
            "socks5-listen=[::1]:18081",
            "port=18080\nsocks-port=18081",
            "interface=127.0.0.2\nport=18080\nsocks-interface=[::1]\nsocks-port=18081",
            "allow-wifi-access=true\nwifi-access-http-port=18080",
        ] {
            let result = preview(&format!("[General]\n{declarations}\n"));
            assert_eq!(result.state, GeneralServicePreviewState::Ready);
            assert!(result.notices.is_empty());
        }
    }

    #[test]
    fn ambiguous_or_invalid_proxy_sources_do_not_claim_access_safety() {
        for declarations in [
            "http-listen=0.0.0.0:18080 #!MACOS-ONLY",
            "proxy-restricted-to-lan=true #!IOS-ONLY",
            "http-listen=127.0.0.1\nHTTP-LISTEN=0.0.0.0",
            "http-port=18080\nHTTP-PORT=18081",
            "interface=0.0.0.0 #!MACOS-ONLY\nport=18080",
            "socks-interface=::1\nSOCKS-INTERFACE=::\nsocks-port=18081",
        ] {
            let result = preview(&format!("[General]\n{declarations}\n"));
            assert_eq!(result.state, GeneralServicePreviewState::NeedsDeclarations);
            assert!(result.notices.is_empty());
        }
        for declarations in [
            "http-listen=mock-secret@proxy.example.test:18080",
            "socks5-listen=invalid",
            "proxy-restricted-to-lan=invalid",
            "http-port=invalid",
            "interface=proxy.example.test\nport=18080",
            "socks-interface=[::1]:18081\nsocks-port=18081",
        ] {
            let result = preview(&format!("[General]\n{declarations}\n"));
            assert_eq!(result.state, GeneralServicePreviewState::InvalidValues);
            assert!(result.notices.is_empty());
            assert!(
                !serde_json::to_string(&result)
                    .unwrap()
                    .contains("mock-secret")
            );
        }
        let result = preview("[General]\nhttp-listen=0.0.0.0\n#!include Other.conf\n");
        assert_eq!(result.state, GeneralServicePreviewState::NeedsSources);
        assert!(result.notices.is_empty());
    }

    #[test]
    fn listener_precedence_and_dependencies_follow_runtime_selection() {
        for (source, expected) in [
            ("", None),
            (
                "external-controller-access = mock-controller@6170\n",
                Some("external-controller-access"),
            ),
            ("http-api = mock-api@6159\n", Some("http-api")),
            (
                "external-controller-access = mock-controller@6170\nhttp-api = mock-api@6159\n",
                Some("http-api"),
            ),
        ] {
            let source =
                format!("[General]\n{source}http-api-tls = true\nhttp-api-web-dashboard = true\n");
            let result = preview(&source);
            assert_eq!(result.state, GeneralServicePreviewState::Ready);
            assert_eq!(result.listener_source, expected);
            let profile = parse_str(&source, &ParseOptions::default()).unwrap();
            let runtime = GeneralSettings::from_profile(&profile);
            assert_eq!(runtime.controller_source(), result.listener_source);
            assert_eq!(
                runtime.controller().is_some(),
                result.listener_source.is_some()
            );
            let plan = crate::runtime::listen::ListenPlan::from_profile_and_overrides(
                &profile, None, None, None, None, None,
            );
            assert_eq!(
                plan.api_port,
                runtime.controller().map(|access| access.port)
            );
            assert_eq!(plan.api_port.is_some(), result.listener_source.is_some());
            if expected.is_none() {
                assert_eq!(
                    result.notices,
                    [
                        GeneralServiceNotice::DashboardNeedsListener,
                        GeneralServiceNotice::TlsNeedsListener
                    ]
                );
            } else {
                assert!(
                    !result
                        .notices
                        .contains(&GeneralServiceNotice::DashboardNeedsListener)
                );
                assert!(
                    !result
                        .notices
                        .contains(&GeneralServiceNotice::TlsNeedsListener)
                );
            }
            assert!(!serde_json::to_string(&result).unwrap().contains("mock-"));
        }
        assert_eq!(
            preview("[General]\nhttp-api=6159\nexternal-controller-access=6170\n").notices,
            [GeneralServiceNotice::HttpApiOverridesController]
        );
    }

    #[test]
    fn source_and_declaration_ambiguity_do_not_claim_listener_selection() {
        for source in [
            "[General]\nhttp-api=6159 #!MACOS-ONLY\n",
            "[General]\nhttp-api=6159\nHTTP-API=6160\n",
            "[General]\nhttp-api=6159\n[General]\nexternal-controller-access=6170\n",
        ] {
            let result = preview(source);
            assert_eq!(result.state, GeneralServicePreviewState::NeedsDeclarations);
            assert!(result.listener_source.is_none());
            assert!(result.notices.is_empty());
        }
        let result = preview("[General]\nhttp-api=6159\n#!include Other.conf\n");
        assert_eq!(result.state, GeneralServicePreviewState::NeedsSources);
        assert!(result.listener_source.is_none());
        assert!(result.notices.is_empty());
    }

    #[test]
    fn invalid_legacy_values_do_not_leak_or_infer_disabled_services() {
        for value in [
            "http-api=mock-secret@invalid",
            "http-api-tls=invalid",
            "http-api-web-dashboard=invalid",
        ] {
            let result = preview(&format!("[General]\n{value}\n"));
            assert_eq!(result.state, GeneralServicePreviewState::InvalidValues);
            assert!(result.listener_source.is_none());
            assert!(result.notices.is_empty());
            assert!(
                !serde_json::to_string(&result)
                    .unwrap()
                    .contains("mock-secret")
            );
        }
        assert_eq!(
            preview("[General]\nhttp-api=\nhttp-api-tls=false\n").state,
            GeneralServicePreviewState::Ready
        );
    }
}
