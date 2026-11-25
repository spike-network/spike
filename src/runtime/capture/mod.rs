//! Read-only compilation of Surge TUN settings into a capture plan.

#[path = "route/gateway/mod.rs"]
pub(crate) mod gateway;
#[path = "route/ip_rewrite.rs"]
mod ip_rewrite;
pub(crate) mod linux_route;
#[path = "tproxy/linux_tproxy.rs"]
pub(crate) mod linux_tproxy;
#[cfg(target_os = "macos")]
#[path = "route/macos_route.rs"]
pub(crate) mod macos_route;
#[cfg(any(target_os = "macos", test))]
#[path = "route/peer_host/mod.rs"]
pub(crate) mod peer_host;
#[path = "route/recovery.rs"]
mod recovery;
#[path = "route/route_manager.rs"]
pub(crate) mod route_manager;
#[path = "tproxy/tproxy.rs"]
pub(crate) mod tproxy;
#[path = "tproxy/tproxy_udp.rs"]
pub(crate) mod tproxy_udp;
#[path = "tun_io/tun/mod.rs"]
pub(crate) mod tun;
pub(crate) mod tun_tcp;
#[path = "tun_io/tun_udp.rs"]
pub(crate) mod tun_udp;
#[path = "tun_io/udp_session_table/mod.rs"]
pub(crate) mod udp_session_table;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use udp_session_table::bench as udp_session_bench;

use crate::profile::{Entry, Profile};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Minimal snapshot surface consumed by transparent capture drivers.
pub(crate) trait CaptureSnapshot: Send + Sync + 'static {
    fn revision(&self) -> u64;
    fn general(&self) -> &std::sync::Arc<crate::runtime::general::GeneralSettings>;
    fn ip_rewrite(&self) -> &std::sync::Arc<crate::profile::IpRewriteRules>;
    fn router(&self) -> &std::sync::Arc<crate::runtime::router::Router>;
    fn engine(&self) -> &std::sync::Arc<crate::runtime::group::PolicyEngine>;
    fn dns(&self) -> &std::sync::Arc<crate::runtime::dns::DnsResolver>;
    fn geoip(&self) -> &std::sync::Arc<crate::runtime::geoip::GeoDb>;
    fn http_inspect(&self) -> &std::sync::Arc<crate::runtime::http_inspect::HttpInspectConfig>;
    fn gateway(&self) -> Option<&std::sync::Arc<gateway::GatewayRuntimePolicy>>;
    fn devices(&self) -> &std::sync::Arc<crate::runtime::device::DeviceRegistry>;
    fn process_metadata(&self)
    -> &std::sync::Arc<crate::runtime::process::ProcessMetadataResolver>;
    fn client_metadata(
        &self,
    ) -> &std::sync::Arc<crate::runtime::client_metadata::ClientMetadataResolver>;
}

/// Version of the machine-readable capture-plan contract.
pub const CAPTURE_PLAN_SCHEMA_VERSION: u32 = 1;

pub use recovery::{
    CAPTURE_RECOVERY_SCHEMA_VERSION, CaptureRecoveryReport, CaptureRecoveryStatus,
    recover_linux_capture,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapturePlanReport {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<CapturePlan>,
    pub issues: Vec<CapturePlanIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapturePlanIssue {
    pub key: String,
    pub line: usize,
    pub value: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapturePlan {
    pub ipv4: CaptureIpv4Plan,
    pub ipv6: CaptureIpv6Plan,
    pub network_scope: CaptureNetworkScope,
    pub gateway: CaptureGatewayPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureIpv4Plan {
    pub default_route: String,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureIpv6Plan {
    pub mode: CaptureIpv6Mode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_route: Option<String>,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureIpv6Mode {
    Off,
    Auto,
    Always,
}

impl CaptureIpv6Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Always => "always",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureNetworkScope {
    pub include_all_networks: bool,
    pub include_local_networks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureGatewayPlan {
    pub restricted_to_lan: bool,
}

impl CapturePlanReport {
    /// Compile the last effective value of every relevant `[General]` key.
    ///
    /// Requirement markers are deliberately not evaluated: entries retain the
    /// same unconditional behavior as the rest of the current runtime until
    /// requirement semantics are designed separately. Platform-only lines are
    /// dropped by the caller's parse options.
    pub fn compile(profile: &Profile) -> Self {
        let mut issues = Vec::new();
        let ipv6_mode = parse_ipv6_mode(profile, &mut issues);
        let include_all_networks =
            parse_bool_setting(profile, "include-all-networks", false, &mut issues);
        let include_local_networks =
            parse_bool_setting(profile, "include-local-networks", false, &mut issues);
        let restricted_to_lan =
            parse_bool_setting(profile, "gateway-restricted-to-lan", true, &mut issues);

        if include_local_networks
            && !include_all_networks
            && let Some(value) = effective_general_value(profile, "include-local-networks")
        {
            issues.push(CapturePlanIssue::new(
                value,
                "requires include-all-networks=true",
            ));
        }

        let included = parse_route_setting(profile, "tun-included-routes", &mut issues);
        let mut excluded = parse_route_setting(profile, "bypass-tun", &mut issues);
        merge_routes(
            &mut excluded,
            parse_route_setting(profile, "tun-excluded-routes", &mut issues),
        );
        merge_routes(
            &mut excluded,
            parse_external_address_routes(profile, &mut issues),
        );

        if ipv6_mode == CaptureIpv6Mode::Off {
            for (prefix, origin) in included.iter().chain(&excluded) {
                if prefix.network.is_ipv6() {
                    issues.push(CapturePlanIssue {
                        key: origin.key.into(),
                        line: origin.line,
                        value: prefix.to_string(),
                        message: "IPv6 routes require ipv6-vif=auto or ipv6-vif=always".into(),
                    });
                }
            }
        }

        for (prefix, origin) in &included {
            if excluded.contains_key(prefix) {
                issues.push(CapturePlanIssue {
                    key: origin.key.into(),
                    line: origin.line,
                    value: prefix.to_string(),
                    message: "the exact prefix is also excluded; remove it from one route list"
                        .into(),
                });
            }
        }

        if !issues.is_empty() {
            return Self {
                schema_version: CAPTURE_PLAN_SCHEMA_VERSION,
                ok: false,
                plan: None,
                issues,
            };
        }

        let plan = CapturePlan {
            ipv4: CaptureIpv4Plan {
                default_route: "0.0.0.0/0".into(),
                included_routes: routes_for_family(&included, false),
                excluded_routes: routes_for_family(&excluded, false),
            },
            ipv6: CaptureIpv6Plan {
                mode: ipv6_mode,
                default_route: (ipv6_mode != CaptureIpv6Mode::Off).then(|| "::/0".into()),
                included_routes: routes_for_family(&included, true),
                excluded_routes: routes_for_family(&excluded, true),
            },
            network_scope: CaptureNetworkScope {
                include_all_networks,
                include_local_networks,
            },
            gateway: CaptureGatewayPlan { restricted_to_lan },
        };
        Self {
            schema_version: CAPTURE_PLAN_SCHEMA_VERSION,
            ok: true,
            plan: Some(plan),
            issues,
        }
    }
}

impl CapturePlan {
    pub fn summary_lines(&self) -> Vec<String> {
        vec![
            format!("ipv4.default={}", self.ipv4.default_route),
            format!("ipv4.include={}", format_routes(&self.ipv4.included_routes)),
            format!("ipv4.exclude={}", format_routes(&self.ipv4.excluded_routes)),
            format!("ipv6.mode={}", self.ipv6.mode.as_str()),
            format!(
                "ipv6.default={}",
                self.ipv6.default_route.as_deref().unwrap_or("disabled")
            ),
            format!("ipv6.include={}", format_routes(&self.ipv6.included_routes)),
            format!("ipv6.exclude={}", format_routes(&self.ipv6.excluded_routes)),
            format!(
                "network-scope.include-all={}",
                self.network_scope.include_all_networks
            ),
            format!(
                "network-scope.include-local={}",
                self.network_scope.include_local_networks
            ),
            format!(
                "gateway.restricted-to-lan={}",
                self.gateway.restricted_to_lan
            ),
        ]
    }
}

impl CapturePlanIssue {
    fn new(value: GeneralValue<'_>, message: impl Into<String>) -> Self {
        Self {
            key: value.key.into(),
            line: value.line,
            value: bounded_value(value.value),
            message: message.into(),
        }
    }
}

pub(crate) fn gateway_restricted_to_lan(profile: &Profile) -> Result<bool, CapturePlanIssue> {
    let mut issues = Vec::new();
    let restricted = parse_bool_setting(profile, "gateway-restricted-to-lan", true, &mut issues);
    match issues.into_iter().next() {
        Some(issue) => Err(issue),
        None => Ok(restricted),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RoutePrefix {
    network: IpAddr,
    prefix: u8,
}

impl RoutePrefix {
    fn parse(value: &str) -> Result<Self, &'static str> {
        let value = value.trim();
        let (address, prefix) = if let Some((address, prefix)) = value.split_once('/') {
            let address = address
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| "address is not IPv4 or IPv6")?;
            let prefix = prefix
                .trim()
                .parse::<u8>()
                .map_err(|_| "prefix length is not an unsigned integer")?;
            (address, prefix)
        } else {
            let address = value
                .parse::<IpAddr>()
                .map_err(|_| "value is not an IP address or CIDR prefix")?;
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            (address, prefix)
        };
        let width = if address.is_ipv4() { 32 } else { 128 };
        if prefix > width {
            return Err("prefix length exceeds the address width");
        }
        Ok(Self {
            network: normalize_network(address, prefix),
            prefix,
        })
    }
}

impl fmt::Display for RoutePrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

#[derive(Debug, Clone, Copy)]
struct RouteOrigin {
    key: &'static str,
    line: usize,
}

#[derive(Debug, Clone, Copy)]
struct GeneralValue<'a> {
    key: &'a str,
    value: &'a str,
    line: usize,
}

fn effective_general_value<'a>(profile: &'a Profile, wanted: &str) -> Option<GeneralValue<'a>> {
    profile
        .first_section("General")?
        .entries
        .iter()
        .rev()
        .find_map(|entry| match entry {
            Entry::KeyValue {
                key, value, line, ..
            } if key.eq_ignore_ascii_case(wanted) => Some(GeneralValue {
                key,
                value,
                line: *line,
            }),
            _ => None,
        })
}

fn parse_bool_setting(
    profile: &Profile,
    key: &'static str,
    default: bool,
    issues: &mut Vec<CapturePlanIssue>,
) -> bool {
    let Some(value) = effective_general_value(profile, key) else {
        return default;
    };
    match value.value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => true,
        "false" | "no" | "off" | "0" => false,
        _ => {
            issues.push(CapturePlanIssue::new(
                value,
                "expected a boolean (true/false)",
            ));
            default
        }
    }
}

fn parse_ipv6_mode(profile: &Profile, issues: &mut Vec<CapturePlanIssue>) -> CaptureIpv6Mode {
    let Some(value) = effective_general_value(profile, "ipv6-vif") else {
        return CaptureIpv6Mode::Off;
    };
    match value.value.trim().to_ascii_lowercase().as_str() {
        "off" | "disabled" => CaptureIpv6Mode::Off,
        "auto" => CaptureIpv6Mode::Auto,
        "always" => CaptureIpv6Mode::Always,
        _ => {
            issues.push(CapturePlanIssue::new(
                value,
                "expected one of disabled, off, auto, or always",
            ));
            CaptureIpv6Mode::Off
        }
    }
}

fn parse_route_setting(
    profile: &Profile,
    key: &'static str,
    issues: &mut Vec<CapturePlanIssue>,
) -> BTreeMap<RoutePrefix, RouteOrigin> {
    let Some(value) = effective_general_value(profile, key) else {
        return BTreeMap::new();
    };
    let mut routes = BTreeMap::new();
    for token in value
        .value
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        match RoutePrefix::parse(token) {
            Ok(prefix) => {
                routes.entry(prefix).or_insert(RouteOrigin {
                    key,
                    line: value.line,
                });
            }
            Err(message) => issues.push(CapturePlanIssue {
                key: key.into(),
                line: value.line,
                value: bounded_value(token),
                message: message.into(),
            }),
        }
    }
    routes
}

fn parse_external_address_routes(
    profile: &Profile,
    issues: &mut Vec<CapturePlanIssue>,
) -> BTreeMap<RoutePrefix, RouteOrigin> {
    let mut routes = BTreeMap::new();
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            let Entry::Named { body, line, .. } = entry else {
                continue;
            };
            let Ok(parsed) = crate::profile::parse_proxy_body(body) else {
                continue;
            };
            if !parsed.type_name.eq_ignore_ascii_case("external") {
                continue;
            }
            for (_, value) in parsed
                .ordered_params
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("addresses"))
            {
                match value.parse::<IpAddr>() {
                    Ok(address) => {
                        let prefix = RoutePrefix {
                            network: address,
                            prefix: if address.is_ipv4() { 32 } else { 128 },
                        };
                        routes.entry(prefix).or_insert(RouteOrigin {
                            key: "external.addresses",
                            line: *line,
                        });
                    }
                    Err(_) => issues.push(CapturePlanIssue {
                        key: "external.addresses".into(),
                        line: *line,
                        value: bounded_value(value),
                        message: "value is not an IPv4 or IPv6 address".into(),
                    }),
                }
            }
        }
    }
    routes
}

fn merge_routes(
    target: &mut BTreeMap<RoutePrefix, RouteOrigin>,
    routes: BTreeMap<RoutePrefix, RouteOrigin>,
) {
    for (prefix, origin) in routes {
        target.entry(prefix).or_insert(origin);
    }
}

fn routes_for_family(routes: &BTreeMap<RoutePrefix, RouteOrigin>, ipv6: bool) -> Vec<String> {
    routes
        .keys()
        .filter(|prefix| prefix.network.is_ipv6() == ipv6)
        .map(ToString::to_string)
        .collect()
}

fn normalize_network(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let bits = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(address) => {
            let bits = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

fn format_routes(routes: &[String]) -> String {
    if routes.is_empty() {
        "none".into()
    } else {
        routes.join(",")
    }
}

fn bounded_value(value: &str) -> String {
    const MAX_CHARS: usize = 160;
    let mut chars = value.trim().chars();
    let mut output: String = chars
        .by_ref()
        .take(MAX_CHARS)
        .map(|character| {
            if character.is_control() {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect();
    if chars.next().is_some() {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn compile(input: &str) -> CapturePlanReport {
        let profile = parse_str(
            input,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        CapturePlanReport::compile(&profile)
    }

    #[test]
    fn compiles_canonical_deduplicated_route_families() {
        let report = compile(
            "[General]\n\
             bypass-tun = 10.1.2.3/8, 192.168.1.10\n\
             tun-excluded-routes = 10.0.0.0/8, 2001:db8::1/64\n\
             tun-included-routes = 192.168.10.9/24, 2001:db8:1::9/64\n\
             ipv6-vif = always\n\
             include-all-networks = true\n\
             include-local-networks = true\n\
             gateway-restricted-to-lan = true\n\
             [Rule]\nFINAL,DIRECT\n",
        );
        assert!(report.ok, "{:?}", report.issues);
        let plan = report.plan.unwrap();
        assert_eq!(plan.ipv4.excluded_routes, ["10.0.0.0/8", "192.168.1.10/32"]);
        assert_eq!(plan.ipv4.included_routes, ["192.168.10.0/24"]);
        assert_eq!(plan.ipv6.excluded_routes, ["2001:db8::/64"]);
        assert_eq!(plan.ipv6.included_routes, ["2001:db8:1::/64"]);
        assert_eq!(plan.ipv6.default_route.as_deref(), Some("::/0"));
        assert!(plan.network_scope.include_all_networks);
        assert!(plan.network_scope.include_local_networks);
        assert!(plan.gateway.restricted_to_lan);
    }

    #[test]
    fn external_addresses_are_excluded_from_linux_capture_routes() {
        let report = compile(
            "[General]\n\
             ipv6-vif = always\n\
             [Proxy]\n\
             Helper = external, exec=/opt/mock-helper, local-port=1080, addresses=203.0.113.10, addresses=2001:db8::10\n\
             [Rule]\nFINAL,Helper\n",
        );
        assert!(report.ok, "{:?}", report.issues);
        let plan = report.plan.unwrap();
        assert_eq!(plan.ipv4.excluded_routes, ["203.0.113.10/32"]);
        assert_eq!(plan.ipv6.excluded_routes, ["2001:db8::10/128"]);
    }

    #[test]
    fn rejects_invalid_and_conflicting_capture_settings() {
        let report = compile(
            "[General]\n\
             tun-included-routes = 10.0.0.0/8, not-a-prefix\n\
             tun-excluded-routes = 10.0.0.0/8\n\
             ipv6-vif = perhaps\n\
             include-local-networks = true\n\
             [Rule]\nFINAL,DIRECT\n",
        );
        assert!(!report.ok);
        assert!(report.plan.is_none());
        assert_eq!(report.issues.len(), 4);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.key == "tun-included-routes"
                    && issue.message.contains("also excluded"))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.key == "include-local-networks"
                    && issue.message.contains("include-all-networks"))
        );
    }

    #[test]
    fn preserves_current_non_evaluation_of_requirement_markers() {
        let report = compile(
            "[General]\n\
             tun-included-routes = 203.0.113.9/24 #!REQUIREMENT SYSTEM==\"macOS\"\n\
             [Rule]\nFINAL,DIRECT\n",
        );
        assert!(report.ok, "{:?}", report.issues);
        assert_eq!(
            report.plan.unwrap().ipv4.included_routes,
            ["203.0.113.0/24"]
        );
    }

    #[test]
    fn defaults_to_ipv4_capture_and_lan_restricted_gateway() {
        let report = compile("[Rule]\nFINAL,DIRECT\n");
        assert!(report.ok);
        let plan = report.plan.unwrap();
        assert_eq!(plan.ipv4.default_route, "0.0.0.0/0");
        assert_eq!(plan.ipv6.mode, CaptureIpv6Mode::Off);
        assert!(plan.ipv6.default_route.is_none());
        assert!(plan.gateway.restricted_to_lan);
    }

    #[test]
    fn accepts_documented_disabled_ipv6_mode_and_legacy_off_alias() {
        for value in ["disabled", "off"] {
            let report = compile(&format!(
                "[General]\nipv6-vif = {value}\n[Rule]\nFINAL,DIRECT\n"
            ));
            assert!(report.ok, "{value}: {:?}", report.issues);
            assert_eq!(report.plan.unwrap().ipv6.mode, CaptureIpv6Mode::Off);
        }
    }

    #[test]
    fn rejects_ipv6_routes_when_ipv6_vif_is_off() {
        let report = compile(
            "[General]\n\
             tun-excluded-routes = 2001:db8::/32\n\
             [Rule]\nFINAL,DIRECT\n",
        );
        assert!(!report.ok);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("ipv6-vif=auto"))
        );
    }
}
