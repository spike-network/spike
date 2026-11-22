//! Source-only service feedback for configuration editors; never starts a listener.

use crate::profile::{
    Entry, ParseOptions, Profile, check_general_value, lookup_general_key, parse_str,
};
use crate::runtime::general::{ControllerAccess, GeneralSettings, parse_bool};
use crate::runtime::listen::{ListenPlan, ListenerOverrides};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Host-owned proxy ports used by source-only editor planning, never modified
/// by a physical profile edit. No credentials belong in this context.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralProxyListenerOverrides {
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub wifi_http_port: Option<u16>,
    pub wifi_socks_port: Option<u16>,
}

impl GeneralProxyListenerOverrides {
    fn listener_overrides(&self) -> ListenerOverrides {
        ListenerOverrides {
            mixed_port: self.mixed_port,
            http_port: self.http_port,
            socks_port: self.socks_port,
            wifi_http_port: self.wifi_http_port,
            wifi_socks_port: self.wifi_socks_port,
            disable_default_mixed_listener: true,
            ..Default::default()
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GeneralProxyRemoteAccess {
    pub state: Option<crate::profile::ProxyListenerRemoteAccess>,
    pub editable: bool,
    pub startup_needs_access_guard: bool,
    pub unavailable_reason: Option<GeneralProxyRemoteAccessUnavailableReason>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeneralProxyRemoteAccessUnavailableReason {
    NeedsSources,
    NeedsDeclarations,
    InvalidValues,
    NoListeners,
    DerivedListener,
    LegacyDeclarations,
    LanSharing,
}

/// Scope feedback for a physical source; only canonical-only listener sets can
/// be changed together without rewriting aliases or host-owned listeners.
pub fn preview_general_proxy_remote_access_for_editor(
    source: &str,
    mixed_port_override: Option<u16>,
) -> Result<GeneralProxyRemoteAccess, String> {
    preview_general_proxy_remote_access_with_overrides_for_editor(
        source,
        &GeneralProxyListenerOverrides {
            mixed_port: mixed_port_override,
            ..Default::default()
        },
    )
}

pub fn preview_general_proxy_remote_access_with_overrides_for_editor(
    source: &str,
    overrides: &GeneralProxyListenerOverrides,
) -> Result<GeneralProxyRemoteAccess, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let mut preview = GeneralProxyRemoteAccess {
        state: None,
        editable: false,
        startup_needs_access_guard: false,
        unavailable_reason: None,
    };
    use GeneralProxyRemoteAccessUnavailableReason as Reason;
    preview.unavailable_reason = match preview_general_services(&profile).state {
        GeneralServicePreviewState::Ready => None,
        GeneralServicePreviewState::NeedsSources => Some(Reason::NeedsSources),
        GeneralServicePreviewState::NeedsDeclarations => Some(Reason::NeedsDeclarations),
        GeneralServicePreviewState::InvalidValues => Some(Reason::InvalidValues),
    };
    if preview.unavailable_reason.is_some() {
        return Ok(preview);
    }
    let plan = ListenPlan::from_profile_and_startup(&profile, &overrides.listener_overrides());
    plan.validate_data_addresses()
        .map_err(|_| "invalid proxy listener configuration")?;
    preview.startup_needs_access_guard = plan
        .security_report(
            false,
            GeneralSettings::from_profile(&profile).proxy_restricted_to_lan,
        )
        .unrestricted_public_data
        .iter()
        .any(|(_, kind)| match *kind {
            "mixed" => overrides.mixed_port.is_some(),
            "http" => overrides.http_port.is_some(),
            "socks" => overrides.socks_port.is_some(),
            _ => false,
        });
    let addresses = plan.data_addrs();
    let local = addresses
        .iter()
        .any(|(address, _)| address.ip().is_loopback());
    let remote = addresses
        .iter()
        .any(|(address, _)| !address.ip().is_loopback());
    use crate::profile::ProxyListenerRemoteAccess;
    preview.state = Some(match (local, remote) {
        (false, false) => ProxyListenerRemoteAccess::Absent,
        (true, false) => ProxyListenerRemoteAccess::Disabled,
        (false, true) => ProxyListenerRemoteAccess::Enabled,
        (true, true) => ProxyListenerRemoteAccess::Mixed,
    });
    let entries = crate::profile::general_profile_entries(source)?;
    let aliases = [
        "interface",
        "socks-interface",
        "port",
        "socks-port",
        "http-port",
        "socks5-port",
        "http-listen-port",
        "socks-listen-port",
    ];
    let has_canonical = entries.iter().any(|entry| {
        ["http-listen", "socks5-listen"]
            .iter()
            .any(|key| entry.key.eq_ignore_ascii_case(key))
    });
    let has_aliases = entries.iter().any(|entry| {
        aliases
            .iter()
            .any(|key| entry.key.eq_ignore_ascii_case(key))
    });
    preview.unavailable_reason = if addresses.is_empty() {
        Some(Reason::NoListeners)
    } else if has_aliases {
        Some(Reason::LegacyDeclarations)
    } else if !has_canonical {
        Some(Reason::DerivedListener)
    } else if plan.wifi_http_port.is_some() || plan.wifi_socks_port.is_some() {
        Some(Reason::LanSharing)
    } else {
        None
    };
    preview.editable = preview.unavailable_reason.is_none();
    Ok(preview)
}

pub fn set_general_proxy_remote_access_for_editor(
    source: &str,
    mixed_port_override: Option<u16>,
    enabled: bool,
) -> Result<String, String> {
    set_general_proxy_remote_access_with_overrides_for_editor(
        source,
        &GeneralProxyListenerOverrides {
            mixed_port: mixed_port_override,
            ..Default::default()
        },
        enabled,
    )
}

pub fn set_general_proxy_remote_access_with_overrides_for_editor(
    source: &str,
    overrides: &GeneralProxyListenerOverrides,
    enabled: bool,
) -> Result<String, String> {
    if !preview_general_proxy_remote_access_with_overrides_for_editor(source, overrides)?.editable {
        return Err(
            "proxy listener scope requires complete source or startup configuration editing"
                .to_string(),
        );
    }
    let entries = crate::profile::general_profile_entries(source)?;
    let mut changes = Vec::new();
    for (key, protocol) in [
        ("http-listen", crate::profile::ProxyListenProtocol::Http),
        ("socks5-listen", crate::profile::ProxyListenProtocol::Socks5),
    ] {
        if let Some(entry) = entries
            .iter()
            .find(|entry| entry.key.eq_ignore_ascii_case(key))
        {
            let value =
                crate::profile::set_proxy_listener_remote_access(protocol, &entry.value, enabled)?;
            if value != entry.value {
                changes.push(crate::profile::GeneralValueChange {
                    key: entry.key.clone(),
                    expected_value: entry.value.clone(),
                    value: Some(value),
                });
            }
        }
    }
    let candidate = crate::profile::update_general_profile_values(source, &changes)?;
    // Distinct endpoints must not collapse into one socket and lose a binding.
    let layout = |source: &str| -> Result<Vec<(std::net::SocketAddr, &'static str)>, String> {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|error| error.to_string())?;
        let plan = ListenPlan::from_profile_and_startup(&profile, &overrides.listener_overrides());
        Ok(plan.data_addrs())
    };
    let before = layout(source)?;
    let after = layout(&candidate)?;
    if !before
        .iter()
        .map(|(address, kind)| (address.port(), kind))
        .eq(after.iter().map(|(address, kind)| (address.port(), kind)))
    {
        return Err("remote access conversion would merge proxy listeners; edit their addresses individually".to_string());
    }
    for ((original, _), (actual, _)) in before.iter().zip(&after) {
        let expected = crate::profile::set_proxy_listener_remote_access(
            crate::profile::ProxyListenProtocol::Socks5,
            &original.to_string(),
            enabled,
        )?;
        if actual.to_string() != expected {
            return Err("remote access conversion would change an existing proxy binding; edit their addresses individually".to_string());
        }
    }
    Ok(candidate)
}

/// Keep editor normalization from moving listeners supplied by the host.
pub fn migrate_general_proxy_listeners_for_editor(
    source: &str,
    mixed_port_override: Option<u16>,
) -> Result<String, String> {
    migrate_general_proxy_listeners_with_overrides_for_editor(
        source,
        &GeneralProxyListenerOverrides {
            mixed_port: mixed_port_override,
            ..Default::default()
        },
    )
}

pub fn migrate_general_proxy_listeners_with_overrides_for_editor(
    source: &str,
    overrides: &GeneralProxyListenerOverrides,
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
    let overrides = overrides.listener_overrides();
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

    #[test]
    fn startup_port_context_matches_runtime_scope_and_security() {
        let source =
            "[General]\nhttp-listen=mock-secret@0.0.0.0:18080\nsocks5-listen=127.0.0.1:18081\n";
        for overrides in [
            GeneralProxyListenerOverrides {
                mixed_port: Some(18082),
                ..Default::default()
            },
            GeneralProxyListenerOverrides {
                http_port: Some(18083),
                ..Default::default()
            },
            GeneralProxyListenerOverrides {
                socks_port: Some(18084),
                ..Default::default()
            },
        ] {
            let profile = parse_str(source, &ParseOptions::default()).unwrap();
            let plan =
                ListenPlan::from_profile_and_startup(&profile, &overrides.listener_overrides());
            let preview =
                preview_general_proxy_remote_access_with_overrides_for_editor(source, &overrides)
                    .unwrap();
            assert!(preview.editable);
            let exposed = plan.security_report(false, false).unrestricted_public_data;
            assert_eq!(preview.startup_needs_access_guard, !exposed.is_empty());
            let guarded = source.to_string() + "proxy-restricted-to-lan=true\n";
            assert!(
                !preview_general_proxy_remote_access_with_overrides_for_editor(
                    &guarded, &overrides
                )
                .unwrap()
                .startup_needs_access_guard
            );
        }
        for overrides in [
            GeneralProxyListenerOverrides {
                wifi_http_port: Some(18085),
                ..Default::default()
            },
            GeneralProxyListenerOverrides {
                wifi_socks_port: Some(18086),
                ..Default::default()
            },
        ] {
            // Wi-Fi port overrides alone do not enable sharing.
            let preview =
                preview_general_proxy_remote_access_with_overrides_for_editor(source, &overrides)
                    .unwrap();
            assert!(preview.editable);
            assert!(!preview.startup_needs_access_guard);
            let shared = source.to_string() + "allow-wifi-access=true\n";
            let preview =
                preview_general_proxy_remote_access_with_overrides_for_editor(&shared, &overrides)
                    .unwrap();
            assert_eq!(
                preview.unavailable_reason,
                Some(GeneralProxyRemoteAccessUnavailableReason::LanSharing)
            );
            assert!(!preview.startup_needs_access_guard);
            assert!(
                set_general_proxy_remote_access_with_overrides_for_editor(
                    &shared, &overrides, false
                )
                .is_err()
            );
        }
    }

    #[test]
    fn startup_port_context_retains_ports_and_binding_guards_during_source_edits() {
        let overrides = GeneralProxyListenerOverrides {
            mixed_port: Some(18082),
            http_port: Some(18083),
            socks_port: Some(18084),
            ..Default::default()
        };
        let source = "[General]\r\nhttp-listen=127.0.0.1:18080 # keep\r\nsocks5-listen=127.0.0.1:18081\r\nproxy-restricted-to-lan=true\r\n";
        let updated =
            set_general_proxy_remote_access_with_overrides_for_editor(source, &overrides, true)
                .unwrap();
        assert_eq!(updated, source.replace("127.0.0.1", "0.0.0.0"));
        let profile = parse_str(&updated, &ParseOptions::default()).unwrap();
        let plan = ListenPlan::from_profile_and_startup(&profile, &overrides.listener_overrides());
        assert_eq!(
            plan.data_addrs()
                .iter()
                .map(|(address, _)| address.port())
                .collect::<Vec<_>>(),
            vec![18082, 18083, 18084]
        );
        assert_eq!(
            set_general_proxy_remote_access_with_overrides_for_editor(&updated, &overrides, false)
                .unwrap(),
            source
        );
        let colliding = GeneralProxyListenerOverrides {
            http_port: Some(18082),
            ..overrides.clone()
        };
        let distinct = source.replace("http-listen=127.0.0.1", "http-listen=127.0.0.2");
        assert!(
            set_general_proxy_remote_access_with_overrides_for_editor(&distinct, &colliding, true)
                .is_err()
        );
        let legacy = "[General]\ninterface=127.0.0.2\nhttp-port=18080\n";
        assert_eq!(
            migrate_general_proxy_listeners_with_overrides_for_editor(legacy, &overrides).unwrap(),
            legacy
        );
        let legacy = "[General]\nhttp-port=18080 # keep\n";
        assert_eq!(
            migrate_general_proxy_listeners_with_overrides_for_editor(legacy, &overrides).unwrap(),
            "[General]\n# keep\nhttp-listen = 18080\n"
        );
    }

    #[test]
    fn unavailable_scope_reasons_follow_existing_editing_guards() {
        use GeneralProxyRemoteAccessUnavailableReason as Reason;
        for (source, reason) in [
            ("[General]\n#!include Other.conf\n", Reason::NeedsSources),
            (
                "[General]\nhttp-listen=127.0.0.1:18080 #!MACOS-ONLY\n",
                Reason::NeedsDeclarations,
            ),
            ("[General]\nhttp-listen=invalid\n", Reason::InvalidValues),
            ("[General]\nloglevel=info\n", Reason::NoListeners),
            ("[General]\nmixed-port=18080\n", Reason::DerivedListener),
            ("[General]\nport=18080\n", Reason::LegacyDeclarations),
            (
                "[General]\nhttp-listen=127.0.0.1:18080\nallow-wifi-access=true\nwifi-access-http-port=18081\n",
                Reason::LanSharing,
            ),
        ] {
            let preview = preview_general_proxy_remote_access_for_editor(source, None).unwrap();
            assert!(!preview.editable);
            assert_eq!(preview.unavailable_reason, Some(reason));
            assert!(set_general_proxy_remote_access_for_editor(source, None, true).is_err());
        }
        let source = "[General]\nhttp-listen=127.0.0.1:18080\n";
        let preview = preview_general_proxy_remote_access_for_editor(source, None).unwrap();
        assert!(preview.editable);
        assert_eq!(preview.unavailable_reason, None);
    }

    #[test]
    fn legacy_numeric_alias_migration_preserves_effective_listener_bindings() {
        for alias in [
            "port",
            "http-port",
            "http-listen-port",
            "socks-port",
            "socks5-port",
            "socks-listen-port",
        ] {
            let protocol = if alias.starts_with("socks") {
                "socks5-listen"
            } else {
                "http-listen"
            };
            for mixed_override in [None, Some(18081)] {
                let source = format!("[General]\n{alias}=18080 # keep\n");
                let migrated =
                    migrate_general_proxy_listeners_for_editor(&source, mixed_override).unwrap();
                assert!(migrated.contains(&format!("{protocol} = 18080")));
                assert!(
                    preview_general_proxy_remote_access_for_editor(&migrated, mixed_override)
                        .unwrap()
                        .editable
                );
                let before = ListenPlan::from_profile_and_startup(
                    &parse_str(&source, &ParseOptions::default()).unwrap(),
                    &ListenerOverrides {
                        mixed_port: mixed_override,
                        disable_default_mixed_listener: true,
                        ..Default::default()
                    },
                );
                let after = ListenPlan::from_profile_and_startup(
                    &parse_str(&migrated, &ParseOptions::default()).unwrap(),
                    &ListenerOverrides {
                        mixed_port: mixed_override,
                        disable_default_mixed_listener: true,
                        ..Default::default()
                    },
                );
                assert_eq!(before.data_addrs(), after.data_addrs());
                assert_eq!(before.api_addr(), after.api_addr());
            }
        }
        let source = "[General]\ninterface=127.0.0.2\nhttp-port=18080\n";
        assert_eq!(
            migrate_general_proxy_listeners_for_editor(source, Some(18081)).unwrap(),
            source
        );
    }
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn editor_migration_preserves_startup_mixed_listener_address() {
        for interface in ["127.0.0.2", "0.0.0.0", "::1", "::", "127.0.0.1"] {
            let source = format!("[General]\ninterface={interface}\nport=18080\n");
            let migrated =
                migrate_general_proxy_listeners_for_editor(&source, Some(18081)).unwrap();
            assert_eq!(migrated == source, interface != "127.0.0.1");
            let original = parse_str(&source, &ParseOptions::default()).unwrap();
            let updated = parse_str(&migrated, &ParseOptions::default()).unwrap();
            let before = ListenPlan::from_profile_and_overrides(
                &original,
                None,
                Some(18081),
                None,
                None,
                None,
            );
            let after = ListenPlan::from_profile_and_overrides(
                &updated,
                None,
                Some(18081),
                None,
                None,
                None,
            );
            assert_eq!(before.data_addrs(), after.data_addrs());
        }
    }

    #[test]
    fn remote_access_scope_edits_canonical_sources_together_without_touching_protection() {
        let source = "[General]\r\nHTTP-LISTEN = mock-secret@127.0.0.2:18080 # keep\r\nsocks5-listen = [::1]\r\nproxy-restricted-to-lan=true\r\n[Rule]\r\nFINAL,DIRECT";
        let preview = preview_general_proxy_remote_access_for_editor(source, None).unwrap();
        assert!(preview.editable);
        assert_eq!(
            preview.state,
            Some(crate::profile::ProxyListenerRemoteAccess::Disabled)
        );
        let updated = set_general_proxy_remote_access_for_editor(source, None, true).unwrap();
        assert_eq!(
            updated,
            source
                .replace("127.0.0.2", "0.0.0.0")
                .replace("[::1]", "[::]")
        );
        let preview = preview_general_proxy_remote_access_for_editor(&updated, None).unwrap();
        assert!(preview.editable);
        assert_eq!(
            preview.state,
            Some(crate::profile::ProxyListenerRemoteAccess::Enabled)
        );
        assert_eq!(
            set_general_proxy_remote_access_for_editor(&updated, None, true).unwrap(),
            updated
        );
        let mixed = source.replace("127.0.0.2", "0.0.0.0");
        assert_eq!(
            preview_general_proxy_remote_access_for_editor(&mixed, None)
                .unwrap()
                .state,
            Some(crate::profile::ProxyListenerRemoteAccess::Mixed)
        );
    }

    #[test]
    fn remote_access_scope_keeps_aliases_sources_and_startup_ownership_visible() {
        for source in [
            "[General]\nhttp-listen=127.0.0.1:18080 #!MACOS-ONLY\n",
            "[General]\nhttp-listen=127.0.0.1:18080\nHTTP-LISTEN=0.0.0.0:18081\n",
            "[General]\nhttp-listen=127.0.0.1:18080\n#!include Other.conf\n",
            "[General]\nhttp-listen=127.0.0.1:18080\n[General]\nsocks5-listen=[::1]\n",
            "[General]\nhttp-listen=127.0.0.1:18080\nallow-wifi-access=true\n",
            "[General]\ninterface=0.0.0.0\nport=18080\n",
            "[General]\nloglevel=info\n",
        ] {
            assert!(
                !preview_general_proxy_remote_access_for_editor(source, None)
                    .unwrap()
                    .editable
            );
            for enabled in [false, true] {
                assert!(set_general_proxy_remote_access_for_editor(source, None, enabled).is_err());
            }
        }
        let source = "[General]\nloglevel=info\n";
        let preview = preview_general_proxy_remote_access_for_editor(source, Some(18081)).unwrap();
        assert!(!preview.editable);
        assert_eq!(
            preview.state,
            Some(crate::profile::ProxyListenerRemoteAccess::Disabled)
        );
        assert!(set_general_proxy_remote_access_for_editor(source, Some(18081), false).is_err());
    }

    #[test]
    fn remote_access_scope_does_not_merge_distinct_protocol_or_authenticated_bindings() {
        for (listeners, enabled) in [
            (
                "http-listen=mock-secret@203.0.113.1:18080\nsocks5-listen=203.0.113.2:18080",
                false,
            ),
            (
                "http-listen=mock-secret@203.0.113.1:18080, mock-other@203.0.113.2:18080",
                false,
            ),
            ("socks5-listen=127.0.0.2:18080, 127.0.0.3:18080", true),
        ] {
            let source = format!("[General]\n{listeners}\n");
            let error =
                set_general_proxy_remote_access_for_editor(&source, None, enabled).unwrap_err();
            assert_eq!(
                error,
                "remote access conversion would merge proxy listeners; edit their addresses individually"
            );
        }
    }

    #[test]
    fn remote_access_scope_preserves_profile_and_startup_mixed_ports() {
        for declarations in [
            "http-listen=mock-secret@127.0.0.1:18080\nsocks5-listen=[::1]:18081",
            "socks5-listen=[::1]:18081\nhttp-listen=mock-secret@127.0.0.1:18080",
        ] {
            for mixed_override in [None, Some(18083)] {
                let source = format!(
                    "[General]\n{declarations}\nmixed-port=18082 # keep\nproxy-restricted-to-lan=true\n"
                );
                let preview =
                    preview_general_proxy_remote_access_for_editor(&source, mixed_override)
                        .unwrap();
                assert!(preview.editable);
                assert!(!preview.startup_needs_access_guard);
                let enabled =
                    set_general_proxy_remote_access_for_editor(&source, mixed_override, true)
                        .unwrap();
                assert_eq!(
                    enabled,
                    source
                        .replace("127.0.0.1", "0.0.0.0")
                        .replace("[::1]", "[::]")
                );
                let profile = parse_str(&enabled, &ParseOptions::default()).unwrap();
                let plan = ListenPlan::from_profile_and_overrides(
                    &profile,
                    None,
                    mixed_override,
                    None,
                    None,
                    None,
                );
                assert_eq!(plan.mixed_port, Some(mixed_override.unwrap_or(18082)));
                assert!(
                    plan.data_addrs()
                        .iter()
                        .all(|(address, _)| address.ip().is_unspecified())
                );
                assert!(plan.validate_security(false, true).is_ok());
                assert_eq!(
                    set_general_proxy_remote_access_for_editor(&enabled, mixed_override, false)
                        .unwrap(),
                    source
                );
            }
        }
    }

    #[test]
    fn remote_access_scope_checks_mixed_auth_and_rejects_implicit_rebinding() {
        let source = "[General]\nhttp-listen=mock-secret@0.0.0.0:18080\n";
        assert!(
            preview_general_services(&parse_str(source, &ParseOptions::default()).unwrap())
                .notices
                .is_empty()
        );
        assert!(
            preview_general_proxy_remote_access_for_editor(source, Some(18081))
                .unwrap()
                .startup_needs_access_guard
        );
        let local = set_general_proxy_remote_access_for_editor(source, Some(18081), false).unwrap();
        assert!(
            !preview_general_proxy_remote_access_for_editor(&local, Some(18081))
                .unwrap()
                .startup_needs_access_guard
        );
        for declarations in [
            "http-listen=[::1]:18080\nsocks5-listen=18081",
            "http-listen=203.0.113.1:18080\nsocks5-listen=18081",
        ] {
            let source = format!("[General]\n{declarations}\n");
            let error =
                set_general_proxy_remote_access_for_editor(&source, Some(18082), true).unwrap_err();
            assert_eq!(
                error,
                "remote access conversion would change an existing proxy binding; edit their addresses individually"
            );
        }
    }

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
