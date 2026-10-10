//! Resolve listener addresses from Profile values and startup overrides.

use crate::profile::{Entry, Profile, parse_http_proxy_listeners, parse_proxy_listen_addresses};
use crate::runtime::general::GeneralSettings;
use anyhow::{Context, Result, bail};
use std::net::SocketAddr;

#[derive(Clone)]
pub struct ListenPlan {
    pub host: String,
    /// Protocol-specific addresses; the shared host remains the mixed fallback.
    pub http_host: String,
    pub socks_host: String,
    http_extra_addrs: Vec<SocketAddr>,
    http_credentials: Vec<Option<String>>,
    socks_extra_addrs: Vec<SocketAddr>,
    http_listen_error: Option<&'static str>,
    socks_listen_error: Option<&'static str>,
    /// Mixed HTTP+SOCKS on one port (preferred when set).
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    /// Control API bind host (may differ from data plane).
    pub api_host: String,
    /// Control API port (connections JSON). `None` = disabled.
    pub api_port: Option<u16>,
    /// Optional API password from `http-api` / `external-controller-access`.
    pub api_password: Option<String>,
    /// Whether the TCP control API performs a TLS handshake.
    pub api_tls: bool,
    /// From `http-api-web-dashboard`.
    pub api_web_dashboard: bool,
    /// Extra HTTP bind for `allow-wifi-access` (always `0.0.0.0`).
    pub wifi_http_port: Option<u16>,
    /// Extra SOCKS5 bind for `allow-wifi-access`.
    pub wifi_socks_port: Option<u16>,
    /// Optional basic auth for Wi‑Fi HTTP proxy.
    pub wifi_http_auth: Option<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerSecurityReport {
    pub unauthenticated_public_control: Option<SocketAddr>,
    pub unrestricted_public_data: Vec<(SocketAddr, &'static str)>,
}

#[derive(Clone)]
pub struct ListenerSecurityConfig {
    plan: ListenerSecurityPlan,
    shared_proxy_auth: bool,
}

#[derive(Clone, Default)]
pub(crate) struct ListenerOverrides {
    pub host: Option<String>,
    pub mixed_port: Option<u16>,
    pub disable_default_mixed_listener: bool,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    pub api_host: Option<String>,
    pub api_token: Option<String>,
    pub disable_control_listener: bool,
    pub disable_control_web_dashboard: bool,
    pub disable_control_tls: bool,
    pub wifi_access: Option<bool>,
    pub wifi_http_port: Option<u16>,
    pub wifi_socks_port: Option<u16>,
}

#[derive(Clone)]
enum ListenerSecurityPlan {
    Dynamic(ListenerOverrides),
    Fixed(ListenPlan),
}

impl ListenerSecurityConfig {
    pub(crate) fn new(overrides: ListenerOverrides, shared_proxy_auth: bool) -> Self {
        Self {
            plan: ListenerSecurityPlan::Dynamic(overrides),
            shared_proxy_auth,
        }
    }

    pub fn for_active_plan(plan: ListenPlan, shared_proxy_auth: bool) -> Self {
        Self {
            plan: ListenerSecurityPlan::Fixed(plan),
            shared_proxy_auth,
        }
    }

    pub fn plan(&self, profile: &Profile) -> ListenPlan {
        match &self.plan {
            ListenerSecurityPlan::Dynamic(overrides) => {
                ListenPlan::from_profile_and_startup(profile, overrides)
            }
            ListenerSecurityPlan::Fixed(plan) => plan.clone(),
        }
    }

    pub fn validate(&self, profile: &Profile, proxy_restricted_to_lan: bool) -> Result<()> {
        self.plan(profile)
            .validate_security(self.shared_proxy_auth, proxy_restricted_to_lan)
    }
}

/// Listeners reachable beyond loopback without authentication or a LAN guard.
#[derive(Debug)]
pub struct UnsafeListenerConfiguration(String);

impl std::fmt::Display for UnsafeListenerConfiguration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "unsafe listener configuration: {}", self.0)
    }
}

impl std::error::Error for UnsafeListenerConfiguration {}

impl UnsafeListenerConfiguration {
    /// Fixed reason for embedding hosts, without addresses or command-line advice.
    pub const SUMMARY: &str =
        "Profile proxy listeners are reachable from other devices without access control";
}

impl ListenerSecurityReport {
    pub fn is_safe(&self) -> bool {
        self.unauthenticated_public_control.is_none() && self.unrestricted_public_data.is_empty()
    }

    pub fn ensure_safe(&self) -> Result<()> {
        let mut issues = Vec::new();
        if let Some(address) = self.unauthenticated_public_control {
            issues.push(format!(
                "control API tcp://{address} is non-loopback and has no authentication; configure http-api=<password>@<host>:{} or bind the API to 127.0.0.1/[::1]",
                address.port()
            ));
        }
        if !self.unrestricted_public_data.is_empty() {
            let listeners = self
                .unrestricted_public_data
                .iter()
                .map(|(address, kind)| format!("{kind} tcp://{address}"))
                .collect::<Vec<_>>()
                .join(", ");
            issues.push(format!(
                "explicit proxy listener(s) are non-loopback without an access guard: {listeners}; use --proxy-auth USERNAME:PASSWORD, set proxy-restricted-to-lan=true, or bind them to 127.0.0.1/[::1]"
            ));
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(UnsafeListenerConfiguration(issues.join("; ")).into())
        }
    }
}

impl ListenPlan {
    pub fn from_profile_and_cli(
        profile: &Profile,
        cli_host: &str,
        cli_mixed: Option<u16>,
        cli_http: Option<u16>,
        cli_socks: Option<u16>,
        cli_api: Option<u16>,
    ) -> Self {
        Self::from_profile_and_overrides(
            profile,
            Some(cli_host),
            cli_mixed,
            cli_http,
            cli_socks,
            cli_api,
        )
    }

    pub fn from_profile_and_overrides(
        profile: &Profile,
        host_override: Option<&str>,
        mixed_override: Option<u16>,
        http_override: Option<u16>,
        socks_override: Option<u16>,
        api_override: Option<u16>,
    ) -> Self {
        Self::from_profile_and_startup(
            profile,
            &ListenerOverrides {
                host: host_override.map(str::to_string),
                mixed_port: mixed_override,
                http_port: http_override,
                socks_port: socks_override,
                api_port: api_override,
                ..Default::default()
            },
        )
    }

    pub(crate) fn from_profile_and_startup(
        profile: &Profile,
        overrides: &ListenerOverrides,
    ) -> Self {
        let general = GeneralSettings::from_profile(profile);
        let mut mixed = None;
        let mut http = None;
        let mut socks = None;
        let mut host = "127.0.0.1".to_string();
        let mut http_host = host.clone();
        let mut socks_host = host.clone();
        let mut http_extra_addrs = Vec::new();
        let mut http_credentials = Vec::new();
        let mut socks_extra_addrs = Vec::new();
        let mut http_listen_error = None;
        let mut socks_listen_error = None;
        let mut http_interface_error = None;
        let mut socks_interface_error = None;

        if let Some(section) = profile.first_section("General") {
            for entry in &section.entries {
                let Entry::KeyValue { key, value, .. } = entry else {
                    continue;
                };
                let v = value.trim();
                match key.to_ascii_lowercase().as_str() {
                    "interface" | "socks-interface" => {
                        let address = v
                            .strip_prefix('[')
                            .and_then(|value| value.strip_suffix(']'))
                            .unwrap_or(v);
                        let (target_host, target_error) = if key.eq_ignore_ascii_case("interface") {
                            (&mut http_host, &mut http_interface_error)
                        } else {
                            (&mut socks_host, &mut socks_interface_error)
                        };
                        match address.parse::<std::net::IpAddr>() {
                            Ok(address) => {
                                *target_host = socket_host(SocketAddr::new(address, 0));
                                *target_error = None;
                            }
                            Err(_) => {
                                *target_error =
                                    Some("interface expects an IP literal without a port")
                            }
                        }
                    }
                    "mixed-port" => {
                        if let Ok(p) = v.parse() {
                            mixed = Some(p);
                        }
                    }
                    "port" | "http-port" => {
                        if let Ok(p) = v.parse() {
                            http = Some(p);
                            http_extra_addrs.clear();
                            http_credentials.clear();
                            http_listen_error = None;
                        } else if let Some((h, p)) = split_listen(v) {
                            http_host = h.clone();
                            host = h;
                            http = Some(p);
                            http_extra_addrs.clear();
                            http_credentials.clear();
                            http_listen_error = None;
                        }
                    }
                    "http-listen-port" => {
                        if let Some((h, p)) = split_listen(v) {
                            http_host = h.clone();
                            host = h;
                            http = Some(p);
                            http_extra_addrs.clear();
                            http_credentials.clear();
                            http_listen_error = None;
                        } else if let Ok(p) = v.parse() {
                            http = Some(p);
                            http_extra_addrs.clear();
                            http_credentials.clear();
                            http_listen_error = None;
                        }
                    }
                    "http-listen" => match parse_http_proxy_listeners(v) {
                        Ok(listeners) => {
                            let addresses: Vec<_> =
                                listeners.iter().map(|listener| listener.address).collect();
                            if v.parse::<u16>().is_err() {
                                http_host = socket_host(addresses[0]);
                                host = http_host.clone();
                            }
                            http = Some(addresses[0].port());
                            http_extra_addrs = addresses.into_iter().skip(1).collect();
                            http_credentials = listeners
                                .into_iter()
                                .map(|listener| listener.credential)
                                .collect();
                            http_listen_error = None;
                        }
                        Err(error) => http_listen_error = Some(error),
                    },
                    "socks-port" | "socks5-port" | "socks-listen-port" => {
                        if let Ok(p) = v.parse() {
                            socks = Some(p);
                            socks_extra_addrs.clear();
                            socks_listen_error = None;
                        }
                    }
                    "socks5-listen" => match parse_proxy_listen_addresses(v, 6153) {
                        Ok(addresses) => {
                            if v.parse::<u16>().is_err() {
                                socks_host = socket_host(addresses[0]);
                                host = socks_host.clone();
                            }
                            socks = Some(addresses[0].port());
                            socks_extra_addrs = addresses.into_iter().skip(1).collect();
                            socks_listen_error = None;
                        }
                        Err(error) => socks_listen_error = Some(error),
                    },
                    _ => {}
                }
            }
        }

        // Explicit CLI/environment values override the Profile. Keeping the
        // host optional prevents the built-in loopback default from masking a
        // configured listen address.
        if let Some(host_override) = &overrides.host {
            host = host_override.to_string();
            http_host = host.clone();
            socks_host = host.clone();
            if let Ok(address) = format_host_port(host_override, 0).parse::<SocketAddr>() {
                for extra in http_extra_addrs.iter_mut().chain(&mut socks_extra_addrs) {
                    let mut mapped = address;
                    mapped.set_port(extra.port());
                    *extra = mapped;
                }
            }
        }
        if let Some(p) = overrides.mixed_port {
            mixed = Some(p);
        }
        if let Some(p) = overrides.http_port {
            http = Some(p);
            http_extra_addrs.clear();
            http_credentials.clear();
            http_listen_error = None;
        }
        if let Some(p) = overrides.socks_port {
            socks = Some(p);
            socks_extra_addrs.clear();
            socks_listen_error = None;
        }

        // Startup port override wins; else use the configured controller.
        // No implicit default port; the controller is enabled only when configured.
        let (profile_api_host, api_port, profile_api_password) =
            if overrides.disable_control_listener {
                (host.clone(), None, None)
            } else if let Some(port) = overrides.api_port {
                let ctrl = general.controller();
                (
                    ctrl.map(|c| c.host.clone()).unwrap_or_else(|| host.clone()),
                    Some(port),
                    ctrl.and_then(|c| c.password.clone()),
                )
            } else if let Some(ctrl) = general.controller() {
                (ctrl.host.clone(), Some(ctrl.port), ctrl.password.clone())
            } else {
                (host.clone(), None, None)
            };
        let api_host = overrides.api_host.clone().unwrap_or(profile_api_host);
        let api_password = if overrides.disable_control_listener {
            None
        } else {
            overrides
                .api_token
                .clone()
                .filter(|token| !token.is_empty())
                .or(profile_api_password)
        };

        // If conf has http+socks but no mixed, keep both.
        // If nothing set, default mixed 6152.
        let uses_default_mixed = mixed.is_none() && http.is_none() && socks.is_none();
        if uses_default_mixed {
            mixed = Some(6152);
        }

        let wifi_access = overrides.wifi_access.unwrap_or(general.allow_wifi_access);
        let (wifi_http_port, wifi_socks_port, wifi_http_auth) = if wifi_access {
            (
                overrides
                    .wifi_http_port
                    .or(general.wifi_access_http_port)
                    .or(http)
                    .or(mixed),
                overrides
                    .wifi_socks_port
                    .or(general.wifi_access_socks5_port)
                    .or(socks),
                general.wifi_access_http_auth.clone(),
            )
        } else {
            (None, None, None)
        };

        // LAN port defaults are independent of suppressing the fallback socket.
        if uses_default_mixed && overrides.disable_default_mixed_listener {
            mixed = None;
        }

        Self {
            host,
            http_host,
            socks_host,
            http_extra_addrs,
            http_credentials,
            socks_extra_addrs,
            http_listen_error: http_listen_error.or(http_interface_error),
            socks_listen_error: socks_listen_error.or(socks_interface_error),
            mixed_port: mixed,
            http_port: http,
            socks_port: socks,
            api_host,
            api_port,
            api_password,
            api_tls: general.http_api_tls && !overrides.disable_control_tls,
            api_web_dashboard: general.http_api_web_dashboard
                && !overrides.disable_control_web_dashboard,
            wifi_http_port,
            wifi_socks_port,
            wifi_http_auth,
        }
    }

    pub fn data_addrs(&self) -> Vec<(SocketAddr, &'static str)> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut push = |address: Option<SocketAddr>, kind: &'static str| {
            if let Some(a) = address
                && seen.insert(a)
            {
                out.push((a, kind));
            }
        };
        if let Some(p) = self.mixed_port {
            push(format_host_port(&self.host, p).parse().ok(), "mixed");
        }
        if let Some(p) = self.http_port {
            push(format_host_port(&self.http_host, p).parse().ok(), "http");
        }
        for address in &self.http_extra_addrs {
            push(Some(*address), "http");
        }
        if let Some(p) = self.socks_port {
            push(format_host_port(&self.socks_host, p).parse().ok(), "socks");
        }
        for address in &self.socks_extra_addrs {
            push(Some(*address), "socks");
        }
        // Wi‑Fi / LAN share always binds 0.0.0.0 so other devices can reach us.
        if let Some(p) = self.wifi_http_port {
            push(Some(SocketAddr::from(([0, 0, 0, 0], p))), "wifi-http");
        }
        if let Some(p) = self.wifi_socks_port {
            push(Some(SocketAddr::from(([0, 0, 0, 0], p))), "wifi-socks");
        }
        out
    }

    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_port.and_then(|port| {
            format_host_port(&self.api_host, port)
                .parse::<SocketAddr>()
                .ok()
        })
    }

    pub(crate) fn http_credentials(&self) -> Vec<(SocketAddr, &str)> {
        let addresses = self
            .http_port
            .and_then(|port| format_host_port(&self.http_host, port).parse().ok())
            .into_iter()
            .chain(self.http_extra_addrs.iter().copied());
        let effective = self.data_addrs();
        let mut seen = std::collections::HashSet::new();
        addresses
            .zip(&self.http_credentials)
            .filter_map(|(address, credential)| {
                if !seen.insert(address) || !effective.contains(&(address, "http")) {
                    return None;
                }
                credential
                    .as_deref()
                    .map(|credential| (address, credential))
            })
            .collect()
    }

    pub(crate) fn http_listener_authentication(
        &self,
    ) -> Vec<(SocketAddr, crate::runtime::ProxyAuth)> {
        self.http_credentials()
            .into_iter()
            .map(|(address, credential)| {
                (
                    address,
                    crate::runtime::ProxyAuth::for_http_listener(credential.to_string()),
                )
            })
            .collect()
    }

    pub fn api_authenticated(&self) -> bool {
        self.api_password
            .as_deref()
            .is_some_and(|password| !password.is_empty())
    }

    pub fn security_report(
        &self,
        shared_proxy_auth: bool,
        proxy_restricted_to_lan: bool,
    ) -> ListenerSecurityReport {
        let unauthenticated_public_control = self
            .api_addr()
            .filter(|address| !address.ip().is_loopback() && !self.api_authenticated());
        let unrestricted_public_data = if shared_proxy_auth || proxy_restricted_to_lan {
            Vec::new()
        } else {
            let authenticated_http = self.http_credentials();
            self.data_addrs()
                .into_iter()
                .filter(|(address, kind)| {
                    !kind.starts_with("wifi-")
                        && !address.ip().is_loopback()
                        && !(*kind == "http"
                            && authenticated_http
                                .iter()
                                .any(|(authenticated, _)| authenticated == address))
                })
                .collect()
        };
        ListenerSecurityReport {
            unauthenticated_public_control,
            unrestricted_public_data,
        }
    }

    pub fn validate_security(
        &self,
        shared_proxy_auth: bool,
        proxy_restricted_to_lan: bool,
    ) -> Result<()> {
        self.validate_data_addresses()?;
        if self.api_port.is_some() {
            self.api_addr().with_context(|| {
                format!(
                    "invalid control API listen address; use an IPv4 or IPv6 literal instead of {:?}",
                    self.api_host
                )
            })?;
        }
        self.security_report(shared_proxy_auth, proxy_restricted_to_lan)
            .ensure_safe()
    }

    pub(crate) fn validate_data_addresses(&self) -> Result<()> {
        for (kind, error) in [
            ("http", self.http_listen_error),
            ("socks", self.socks_listen_error),
        ] {
            if let Some(error) = error {
                bail!("invalid {kind} proxy listen address: {error}");
            }
        }
        for (host, port, kind) in [
            (&self.host, self.mixed_port, "mixed"),
            (&self.http_host, self.http_port, "http"),
            (&self.socks_host, self.socks_port, "socks"),
        ] {
            if let Some(port) = port {
                format_host_port(host, port)
                    .parse::<SocketAddr>()
                    .with_context(|| {
                        format!(
                            "invalid {kind} proxy listen address; use an IPv4 or IPv6 literal instead of {:?}",
                            host
                        )
                    })?;
            }
        }
        Ok(())
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn socket_host(address: SocketAddr) -> String {
    match address {
        SocketAddr::V6(address) if address.scope_id() != 0 => {
            format!("{}%{}", address.ip(), address.scope_id())
        }
        _ => address.ip().to_string(),
    }
}

fn split_listen(v: &str) -> Option<(String, u16)> {
    // [::1]:port or host:port or 0.0.0.0:6152
    if v.starts_with('[') {
        if let Some((h, rest)) = v.split_once(']')
            && let Some(p) = rest.strip_prefix(':')
            && let Ok(port) = p.parse()
        {
            return Some((h[1..].to_string(), port));
        }
        return None;
    }
    if let Some((h, p)) = v.rsplit_once(':')
        && let Ok(port) = p.parse()
    {
        return Some((h.to_string(), port));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn profile_plan(general: &str) -> ListenPlan {
        let profile = parse_str(
            &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None)
    }

    #[test]
    fn migrated_legacy_pairs_keep_listener_plans_and_security() {
        for interface in ["127.0.0.2", "0.0.0.0", "::1", "[::]"] {
            let source = format!(
                "[General]\ninterface={interface}\nport=18080\nsocks-interface=[::1]\nsocks-port=18081\nallow-wifi-access=true\nhttp-api=mock-secret@127.0.0.1:18082\n"
            );
            let migrated = crate::profile::migrate_general_proxy_listeners(&source).unwrap();
            assert_ne!(source, migrated);
            let original = parse_str(&source, &ParseOptions::default()).unwrap();
            let updated = parse_str(&migrated, &ParseOptions::default()).unwrap();
            for host in [None, Some("127.0.0.1"), Some("::1")] {
                let before =
                    ListenPlan::from_profile_and_overrides(&original, host, None, None, None, None);
                let after =
                    ListenPlan::from_profile_and_overrides(&updated, host, None, None, None, None);
                assert_eq!(before.data_addrs(), after.data_addrs());
                assert_eq!(before.api_addr(), after.api_addr());
                assert_eq!(
                    before.security_report(false, false),
                    after.security_report(false, false)
                );
            }
        }
    }

    #[test]
    fn editor_migration_preserves_startup_mixed_listener_address() {
        for interface in ["127.0.0.2", "0.0.0.0", "::1", "::", "127.0.0.1"] {
            let source = format!("[General]\ninterface={interface}\nport=18080\n");
            let migrated =
                crate::runtime::migrate_general_proxy_listeners_for_editor(&source, Some(18081))
                    .unwrap();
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
    fn legacy_proxy_interfaces_bind_independent_protocol_addresses() {
        for general in [
            "interface=127.0.0.2\nport=18080\nsocks-interface=::1\nsocks-port=18081\nmixed-port=18082",
            "port=18080\ninterface=127.0.0.2\nsocks-port=18081\nsocks-interface=[::1]\nmixed-port=18082",
        ] {
            let plan = profile_plan(general);
            assert_eq!(
                plan.data_addrs(),
                vec![
                    ("127.0.0.1:18082".parse().unwrap(), "mixed"),
                    ("127.0.0.2:18080".parse().unwrap(), "http"),
                    ("[::1]:18081".parse().unwrap(), "socks"),
                ]
            );
            assert!(plan.validate_data_addresses().is_ok());
        }
        let plan = profile_plan("interface=0.0.0.0\nsocks-interface=::");
        assert_eq!(
            plan.data_addrs(),
            vec![("127.0.0.1:6152".parse().unwrap(), "mixed")]
        );
    }

    #[test]
    fn legacy_proxy_interfaces_keep_order_overrides_and_security_guards() {
        let plan =
            profile_plan("interface=0.0.0.0\nport=18080\nsocks-interface=::\nsocks-port=18081");
        assert_eq!(
            plan.security_report(false, false)
                .unrestricted_public_data
                .len(),
            2
        );
        assert!(plan.validate_security(false, true).is_ok());
        let plan = profile_plan("interface=0.0.0.0\nport=18080\nhttp-listen=127.0.0.1:18081");
        assert_eq!(
            plan.data_addrs(),
            vec![("127.0.0.1:18081".parse().unwrap(), "http")]
        );
        let plan = profile_plan("http-listen=127.0.0.1:18081\ninterface=127.0.0.2\nport=18082");
        assert_eq!(
            plan.data_addrs(),
            vec![("127.0.0.2:18082".parse().unwrap(), "http")]
        );

        let profile = parse_str(
            "[General]\ninterface=0.0.0.0\nport=18080\nsocks-interface=::\nsocks-port=18081\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_overrides(
            &profile,
            Some("127.0.0.1"),
            None,
            Some(18082),
            Some(18083),
            None,
        );
        assert_eq!(
            plan.data_addrs(),
            vec![
                ("127.0.0.1:18082".parse().unwrap(), "http"),
                ("127.0.0.1:18083".parse().unwrap(), "socks"),
            ]
        );
        assert!(plan.validate_security(false, false).is_ok());
        for general in [
            "interface=invalid\nport=18080",
            "socks-interface=invalid\nsocks-port=18081",
        ] {
            assert!(profile_plan(general).validate_data_addresses().is_err());
        }
    }

    #[test]
    fn suppressing_default_mixed_keeps_explicit_and_lan_listeners() {
        for general in [
            "",
            "mixed-port=18080",
            "http-listen=127.0.0.1:18080,[::1]:18081",
            "socks5-listen=[::1]:18082",
            "allow-wifi-access=true",
        ] {
            let profile = parse_str(
                &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let defaults =
                ListenPlan::from_profile_and_startup(&profile, &ListenerOverrides::default());
            let suppressed = ListenPlan::from_profile_and_startup(
                &profile,
                &ListenerOverrides {
                    disable_default_mixed_listener: true,
                    ..Default::default()
                },
            );
            let expected: Vec<_> = defaults
                .data_addrs()
                .into_iter()
                .filter(|(_, kind)| *kind != "mixed" || general.contains("mixed-port"))
                .collect();
            assert_eq!(suppressed.data_addrs(), expected, "{general}");
        }
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let explicit = ListenPlan::from_profile_and_startup(
            &profile,
            &ListenerOverrides {
                disable_default_mixed_listener: true,
                mixed_port: Some(18080),
                ..Default::default()
            },
        );
        assert_eq!(explicit.mixed_port, Some(18080));
        assert_eq!(profile_plan("").mixed_port, Some(6152));
    }

    #[test]
    fn protocol_hosts_remain_independent_in_either_declaration_order() {
        for general in [
            "http-listen=127.0.0.2:18080\nsocks5-listen=[::1]:18080",
            "socks5-listen=[::1]:18080\nhttp-listen=127.0.0.2:18080",
        ] {
            let plan = profile_plan(general);
            assert_eq!(
                plan.data_addrs(),
                vec![
                    ("127.0.0.2:18080".parse().unwrap(), "http"),
                    ("[::1]:18080".parse().unwrap(), "socks"),
                ]
            );
            plan.validate_security(false, false).unwrap();
        }
    }

    #[test]
    fn listen_lists_preserve_order_and_deduplicate_complete_addresses() {
        let plan = profile_plan(
            "http-listen=127.0.0.1:18080,[::1]:18081,127.0.0.1:18080\nsocks5-listen=[::1]:18080,127.0.0.1:18082",
        );
        assert_eq!(
            plan.data_addrs(),
            vec![
                ("127.0.0.1:18080".parse().unwrap(), "http"),
                ("[::1]:18081".parse().unwrap(), "http"),
                ("[::1]:18080".parse().unwrap(), "socks"),
                ("127.0.0.1:18082".parse().unwrap(), "socks"),
            ]
        );
        plan.validate_security(false, false).unwrap();
        assert_eq!(plan.http_port, Some(18080));
        assert_eq!(plan.socks_port, Some(18080));
    }

    #[test]
    fn ipv6_scope_ids_survive_first_member_and_host_override() {
        let profile = parse_str(
            "[General]\nhttp-listen=[fe80::1%2]:18080,[fe80::2%3]:18081\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let configured =
            ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
        assert_eq!(
            configured.data_addrs(),
            vec![
                ("[fe80::1%2]:18080".parse().unwrap(), "http"),
                ("[fe80::2%3]:18081".parse().unwrap(), "http"),
            ]
        );
        let overridden = ListenPlan::from_profile_and_overrides(
            &profile,
            Some("fe80::3%4"),
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            overridden.data_addrs(),
            vec![
                ("[fe80::3%4]:18080".parse().unwrap(), "http"),
                ("[fe80::3%4]:18081".parse().unwrap(), "http"),
            ]
        );
    }

    #[test]
    fn address_only_lists_use_protocol_defaults_and_first_port_for_lan() {
        let plan = profile_plan(
            "http-listen=127.0.0.1,[::1]:18080\nsocks5-listen=[::1],127.0.0.1:18081\nallow-wifi-access=true",
        );
        assert_eq!(plan.http_port, Some(6152));
        assert_eq!(plan.socks_port, Some(6153));
        assert_eq!(plan.wifi_http_port, Some(6152));
        assert_eq!(plan.wifi_socks_port, Some(6153));
        assert_eq!(plan.data_addrs().len(), 6);
    }

    #[test]
    fn startup_host_maps_all_addresses_and_port_replaces_only_its_protocol_list() {
        let profile = parse_str("[General]\nhttp-listen=127.0.0.1:18080,[::1]:18081\nsocks5-listen=[::1]:18082,127.0.0.1:18083\n", &ParseOptions::default()).unwrap();
        let host_only =
            ListenPlan::from_profile_and_overrides(&profile, Some("[::1]"), None, None, None, None);
        assert_eq!(
            host_only.data_addrs(),
            vec![
                ("[::1]:18080".parse().unwrap(), "http"),
                ("[::1]:18081".parse().unwrap(), "http"),
                ("[::1]:18082".parse().unwrap(), "socks"),
                ("[::1]:18083".parse().unwrap(), "socks"),
            ]
        );
        let port_only =
            ListenPlan::from_profile_and_overrides(&profile, None, None, Some(18084), None, None);
        assert_eq!(
            port_only.data_addrs(),
            vec![
                ("127.0.0.1:18084".parse().unwrap(), "http"),
                ("[::1]:18082".parse().unwrap(), "socks"),
                ("127.0.0.1:18083".parse().unwrap(), "socks"),
            ]
        );
    }

    #[test]
    fn legacy_aliases_replace_lists_in_declaration_order() {
        let plan = profile_plan(
            "http-listen=127.0.0.1:18080,[::1]:18081\nhttp-port=18082\nsocks5-listen=[::1]:18083,127.0.0.1:18084\nsocks-port=18085",
        );
        assert_eq!(
            plan.data_addrs(),
            vec![
                ("127.0.0.1:18082".parse().unwrap(), "http"),
                ("[::1]:18085".parse().unwrap(), "socks"),
            ]
        );
        let plan = profile_plan("http-port=18082\nhttp-listen=127.0.0.1:18080,[::1]:18081");
        assert_eq!(plan.data_addrs().len(), 2);
        let plan = profile_plan(
            "mixed-port=18079\nhttp-listen=127.0.0.2:18080,[::1]:18081\nsocks5-listen=[::1]:18082\nhttp-listen=18083",
        );
        assert_eq!(
            plan.data_addrs(),
            vec![
                ("[::1]:18079".parse().unwrap(), "mixed"),
                ("127.0.0.2:18083".parse().unwrap(), "http"),
                ("[::1]:18082".parse().unwrap(), "socks"),
            ]
        );
    }

    #[test]
    fn every_list_member_requires_valid_syntax_and_public_listener_guard() {
        for value in [
            "127.0.0.1:18080,",
            "127.0.0.1:18080,proxy.example.test:18081",
            "mock-secret@proxy.example.test:18080",
        ] {
            let plan = profile_plan(&format!("http-listen={value}"));
            let error = plan.validate_security(true, true).unwrap_err().to_string();
            assert!(error.contains("invalid http proxy listen address"));
            assert!(!error.contains("mock-secret"));
        }
        let plan = profile_plan(
            "http-listen=127.0.0.1:18080,0.0.0.0:18081\nsocks5-listen=[::1]:18082,[::]:18083",
        );
        assert_eq!(
            plan.security_report(false, false).unrestricted_public_data,
            vec![
                ("0.0.0.0:18081".parse().unwrap(), "http"),
                ("[::]:18083".parse().unwrap(), "socks"),
            ]
        );
        assert!(plan.validate_security(false, false).is_err());
        plan.validate_security(true, false).unwrap();
        plan.validate_security(false, true).unwrap();
    }

    #[test]
    fn port_only_protocol_keeps_loopback_when_other_protocol_has_explicit_host() {
        let plan = profile_plan("http-listen=127.0.0.2:18080\nsocks-port=18081");
        assert_eq!(
            plan.data_addrs()[1],
            ("127.0.0.1:18081".parse().unwrap(), "socks")
        );
        let plan = profile_plan("socks5-listen=[::1]:18081\nhttp-port=18080");
        assert_eq!(
            plan.data_addrs()[0],
            ("127.0.0.1:18080".parse().unwrap(), "http")
        );
    }

    #[test]
    fn http_credentials_follow_effective_listeners_and_overrides() {
        let plan = profile_plan(
            "http-listen=mock-user:mock-pass@0.0.0.0:18080,127.0.0.1:18081,mock-secret@[::]:18082",
        );
        assert_eq!(
            plan.http_credentials(),
            vec![
                ("0.0.0.0:18080".parse().unwrap(), "mock-user:mock-pass"),
                ("[::]:18082".parse().unwrap(), "mock-secret")
            ]
        );
        plan.validate_security(false, false).unwrap();
        let plan = profile_plan("http-listen=mock-secret@0.0.0.0:18080,0.0.0.0:18081");
        assert_eq!(
            plan.security_report(false, false).unrestricted_public_data,
            vec![("0.0.0.0:18081".parse().unwrap(), "http")]
        );
        for general in [
            "http-listen=0.0.0.0:18080,mock-secret@0.0.0.0:18080",
            "mixed-port=18080\ninterface=0.0.0.0\nhttp-listen=mock-secret@0.0.0.0:18080",
            "http-listen=mock-secret@0.0.0.0:18080\nhttp-port=18081",
        ] {
            assert!(profile_plan(general).http_credentials().is_empty());
        }
        let profile = parse_str(
            "[General]\nhttp-listen=mock-secret@127.0.0.2:18080,mock-user:mock-pass@[::1]:18081\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let host = ListenPlan::from_profile_and_overrides(
            &profile,
            Some("127.0.0.1"),
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            host.http_credentials(),
            vec![
                ("127.0.0.1:18080".parse().unwrap(), "mock-secret"),
                ("127.0.0.1:18081".parse().unwrap(), "mock-user:mock-pass")
            ]
        );
        let port =
            ListenPlan::from_profile_and_overrides(&profile, None, None, Some(18082), None, None);
        assert!(port.http_credentials().is_empty());
    }

    #[test]
    fn host_override_applies_to_both_protocols_but_port_override_does_not() {
        let profile = parse_str(
            "[General]\nhttp-listen=127.0.0.2:18080\nsocks5-listen=[::1]:18081\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions { expand_includes: false, ..Default::default() },
        ).unwrap();
        let port_only =
            ListenPlan::from_profile_and_overrides(&profile, None, None, Some(18082), None, None);
        assert_eq!(
            port_only.data_addrs()[0].0,
            "127.0.0.2:18082".parse().unwrap()
        );
        assert_eq!(port_only.data_addrs()[1].0, "[::1]:18081".parse().unwrap());
        let host_override = ListenPlan::from_profile_and_overrides(
            &profile,
            Some("127.0.0.1"),
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            host_override.data_addrs(),
            vec![
                ("127.0.0.1:18080".parse().unwrap(), "http"),
                ("127.0.0.1:18081".parse().unwrap(), "socks"),
            ]
        );
    }

    #[test]
    fn address_dedup_preserves_mixed_and_http_precedence() {
        let plan = profile_plan(
            "mixed-port=18080\nhttp-listen=127.0.0.2:18080\nsocks5-listen=[::1]:18080",
        );
        assert_eq!(
            plan.data_addrs(),
            vec![
                ("[::1]:18080".parse().unwrap(), "mixed"),
                ("127.0.0.2:18080".parse().unwrap(), "http"),
            ]
        );
        let plan = profile_plan("http-listen=127.0.0.1:18080\nsocks5-listen=127.0.0.1:18080");
        assert_eq!(
            plan.data_addrs(),
            vec![("127.0.0.1:18080".parse().unwrap(), "http")]
        );
    }

    #[test]
    fn public_and_invalid_protocol_hosts_cannot_be_masked_by_other_protocol() {
        let plan = profile_plan("http-listen=0.0.0.0:18080\nsocks5-listen=127.0.0.1:18081");
        assert_eq!(
            plan.security_report(false, false).unrestricted_public_data,
            vec![("0.0.0.0:18080".parse().unwrap(), "http")]
        );
        assert!(plan.validate_security(false, false).is_err());
        plan.validate_security(false, true).unwrap();
        let plan =
            profile_plan("http-listen=proxy.example.test:18080\nsocks5-listen=127.0.0.1:18081");
        assert!(
            plan.validate_security(false, true)
                .unwrap_err()
                .to_string()
                .contains("invalid http proxy listen address")
        );
    }

    #[test]
    fn ports_from_general() {
        let p = parse_str(
            "[General]\nport = 1235\nsocks-port = 1234\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, Some(9999));
        assert_eq!(plan.http_port, Some(1235));
        assert_eq!(plan.socks_port, Some(1234));
        assert_eq!(plan.api_port, Some(9999));
    }

    #[test]
    fn explicit_host_override_wins_over_profile_host() {
        let profile = parse_str(
            "[General]\nhttp-listen = 127.0.0.2:1235\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let configured =
            ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
        assert_eq!(configured.host, "127.0.0.2");
        assert_eq!(configured.http_port, Some(1235));

        let overridden = ListenPlan::from_profile_and_overrides(
            &profile,
            Some("127.0.0.1"),
            None,
            Some(2235),
            None,
            None,
        );
        assert_eq!(overridden.host, "127.0.0.1");
        assert_eq!(overridden.http_port, Some(2235));
    }

    #[test]
    fn api_from_http_api_conf() {
        let p = parse_str(
            "[General]\nhttp-api = secret@0.0.0.0:6159\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.api_port, Some(6159));
        assert_eq!(plan.api_host, "0.0.0.0");
        assert_eq!(plan.api_password.as_deref(), Some("secret"));
    }

    #[test]
    fn startup_api_token_overrides_profile_credential() {
        let profile = parse_str(
            "[General]\nhttp-api = profile-secret@127.0.0.1:6159\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_startup(
            &profile,
            &ListenerOverrides {
                api_port: Some(6170),
                api_host: Some("127.0.0.1".to_string()),
                api_token: Some("ephemeral-secret".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(plan.api_port, Some(6170));
        assert_eq!(plan.api_host, "127.0.0.1");
        assert_eq!(plan.api_password.as_deref(), Some("ephemeral-secret"));
    }

    #[test]
    fn embedded_host_can_suppress_profile_control_listener() {
        let profile = parse_str(
            "[General]\nhttp-api = profile-secret@127.0.0.1:6159\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_startup(
            &profile,
            &ListenerOverrides {
                api_port: Some(6170),
                api_token: Some("ephemeral-secret".to_string()),
                disable_control_listener: true,
                ..Default::default()
            },
        );
        assert_eq!(plan.api_port, None);
        assert_eq!(plan.api_password, None);
    }

    #[test]
    fn api_disabled_without_conf_or_cli() {
        let p = parse_str(
            "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.api_port, None);
    }

    #[test]
    fn listener_security_classifies_ipv4_and_ipv6_loopback_and_wildcards() {
        let profile = parse_str(
            "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        for host in ["127.0.0.1", "::1"] {
            let plan =
                ListenPlan::from_profile_and_cli(&profile, host, None, None, None, Some(6170));
            assert!(plan.security_report(false, false).is_safe(), "{host}");
        }

        for host in ["0.0.0.0", "::", "192.168.1.10", "2001:db8::10"] {
            let plan =
                ListenPlan::from_profile_and_cli(&profile, host, None, None, None, Some(6170));
            let report = plan.security_report(false, false);
            assert!(report.unauthenticated_public_control.is_some(), "{host}");
            assert_eq!(report.unrestricted_public_data.len(), 1, "{host}");
        }
    }

    #[test]
    fn authentication_or_lan_restriction_allows_public_data_listener() {
        let profile = parse_str(
            "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&profile, "0.0.0.0", None, None, None, None);
        assert!(plan.validate_security(true, false).is_ok());
        assert!(plan.validate_security(false, true).is_ok());
        let error = plan.validate_security(false, false).unwrap_err();
        assert!(
            error
                .downcast_ref::<UnsafeListenerConfiguration>()
                .is_some()
        );
    }

    #[test]
    fn wifi_listener_relies_on_its_existing_lan_only_guard() {
        let profile = parse_str(
            "[General]\nallow-wifi-access = true\nwifi-access-http-port = 6153\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", None, None, None, None);
        assert!(plan.validate_security(false, false).is_ok());
        assert!(
            plan.data_addrs()
                .iter()
                .any(|(address, kind)| *kind == "wifi-http" && address.ip().is_unspecified())
        );
    }

    #[test]
    fn empty_control_password_does_not_guard_public_api() {
        let profile = parse_str(
            "[General]\nhttp-api = @0.0.0.0:6170\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", None, None, None, None);
        assert!(!plan.api_authenticated());
        assert!(
            plan.security_report(false, false)
                .unauthenticated_public_control
                .is_some()
        );
    }

    #[test]
    fn active_public_listener_cannot_lose_its_reload_guard() {
        let initial = parse_str(
            "[General]\nhttp-listen = 0.0.0.0:6152\nproxy-restricted-to-lan = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let candidate = parse_str(
            "[General]\nhttp-listen = 127.0.0.1:6152\nproxy-restricted-to-lan = false\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let active = ListenPlan::from_profile_and_overrides(&initial, None, None, None, None, None);
        let security = ListenerSecurityConfig::for_active_plan(active, false);
        assert!(security.validate(&candidate, false).is_err());
    }

    #[test]
    fn enabled_listener_with_unparseable_host_fails_validation() {
        let profile = parse_str(
            "[General]\nhttp-api = secret@control.example:6170\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan =
            ListenPlan::from_profile_and_cli(&profile, "proxy.example", None, None, None, None);
        let error = plan.validate_security(false, false).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid mixed proxy listen address")
        );
        assert!(
            error
                .downcast_ref::<UnsafeListenerConfiguration>()
                .is_none()
        );

        let plan = ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", None, None, None, None);
        let error = plan.validate_security(false, false).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid control API listen address")
        );
    }

    #[test]
    fn listen_port_aliases() {
        let p = parse_str(
            "[General]\nhttp-listen-port = 2080\nsocks-listen-port = 1080\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.http_port, Some(2080));
        assert_eq!(plan.socks_port, Some(1080));
    }

    #[test]
    fn allow_wifi_access_binds() {
        let p = parse_str(
            "[General]\nallow-wifi-access = true\nwifi-access-http-port = 2080\nwifi-access-socks5-port = 6153\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.wifi_http_port, Some(2080));
        assert_eq!(plan.wifi_socks_port, Some(6153));
        let addrs = plan.data_addrs();
        assert!(
            addrs
                .iter()
                .any(|(a, k)| *k == "wifi-http" && a.port() == 2080)
        );
        assert!(
            addrs
                .iter()
                .any(|(a, k)| *k == "wifi-socks" && a.port() == 6153)
        );
    }

    #[test]
    fn startup_can_disable_or_move_profile_wifi_listener() {
        let profile = parse_str(
            "[General]\nallow-wifi-access = true\nwifi-access-http-port = 2080\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let disabled = ListenPlan::from_profile_and_startup(
            &profile,
            &ListenerOverrides {
                wifi_access: Some(false),
                wifi_http_port: Some(3080),
                ..Default::default()
            },
        );
        assert_eq!(disabled.wifi_http_port, None);
        assert_eq!(disabled.wifi_socks_port, None);

        let moved = ListenPlan::from_profile_and_startup(
            &profile,
            &ListenerOverrides {
                wifi_http_port: Some(3080),
                wifi_socks_port: Some(3081),
                ..Default::default()
            },
        );
        assert_eq!(moved.wifi_http_port, Some(3080));
        assert_eq!(moved.wifi_socks_port, Some(3081));
    }
}
