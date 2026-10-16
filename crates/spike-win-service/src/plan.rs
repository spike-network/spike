//! The TUN plan an application prepared with spike-core. The service parses
//! and validates it again: nothing that crosses the control pipe is trusted.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Alias of the adapter the service creates; spike-core never selects it as
/// a physical outlet.
pub const ADAPTER_NAME: &str = "Spike";
pub const MTU: u32 = 1500;
pub const IPV4_ADDRESS: &str = "198.18.0.1/15";
pub const IPV6_ADDRESS: &str = "fd00:6152::1/64";
pub const DNS_SERVER: &str = "198.18.0.2";
const MAX_ROUTES: usize = 512;
const MAX_ALIAS_BYTES: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunPlan {
    pub schema_version: u32,
    pub mtu: u32,
    pub ipv4_address: String,
    pub ipv6_address: Option<String>,
    pub physical_interface: String,
    pub dns_server: String,
    pub capture_plan: Capture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub ipv4: Ipv4Capture,
    pub ipv6: Ipv6Capture,
    pub network_scope: NetworkScope,
    pub gateway: Gateway,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Capture {
    pub default_route: String,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Capture {
    pub mode: Ipv6Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_route: Option<String>,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Mode {
    Off,
    Auto,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkScope {
    pub include_all_networks: bool,
    pub include_local_networks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    pub restricted_to_lan: bool,
}

/// Validated routes of one address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyRoutes {
    pub included: Vec<Prefix>,
    pub excluded: Vec<Prefix>,
}

impl TunPlan {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let plan: Self = serde_json::from_value(value).context("invalid TUN plan")?;
        plan.validate()?;
        Ok(plan)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "unsupported TUN plan version");
        ensure!(
            self.mtu == MTU && self.ipv4_address == IPV4_ADDRESS && self.dns_server == DNS_SERVER,
            "unexpected TUN interface or DNS settings"
        );
        ensure!(
            self.ipv6_address
                .as_deref()
                .is_none_or(|v| v == IPV6_ADDRESS),
            "unexpected TUN IPv6 address"
        );
        ensure!(
            valid_alias(&self.physical_interface),
            "invalid physical TUN outlet"
        );
        let capture = &self.capture_plan;
        ensure!(
            !capture.network_scope.include_all_networks
                && !capture.network_scope.include_local_networks,
            "traditional TUN does not implement include-all-networks/include-local-networks"
        );
        ensure!(
            capture.ipv4.default_route == "0.0.0.0/0",
            "unexpected IPv4 default route"
        );
        ensure!(
            capture
                .ipv6
                .default_route
                .as_deref()
                .is_none_or(|v| v == "::/0"),
            "unexpected IPv6 default route"
        );
        match capture.ipv6.mode {
            Ipv6Mode::Off => ensure!(self.ipv6_address.is_none(), "IPv6 is off"),
            Ipv6Mode::Always => ensure!(self.ipv6_address.is_some(), "IPv6 is required"),
            Ipv6Mode::Auto => {}
        }
        self.ipv4_routes()?;
        self.ipv6_routes()?;
        Ok(())
    }

    pub fn ipv4_routes(&self) -> Result<FamilyRoutes> {
        let ipv4 = &self.capture_plan.ipv4;
        family_routes(&ipv4.included_routes, &ipv4.excluded_routes, false)
    }

    pub fn ipv6_routes(&self) -> Result<FamilyRoutes> {
        let ipv6 = &self.capture_plan.ipv6;
        family_routes(&ipv6.included_routes, &ipv6.excluded_routes, true)
    }
}

fn family_routes(included: &[String], excluded: &[String], ipv6: bool) -> Result<FamilyRoutes> {
    ensure!(
        included.len() + excluded.len() <= MAX_ROUTES,
        "too many TUN routes"
    );
    let parse = |values: &[String]| -> Result<Vec<Prefix>> {
        values
            .iter()
            .map(|value| {
                let prefix: Prefix = value.parse()?;
                ensure!(prefix.address.is_ipv6() == ipv6, "route family mismatch");
                Ok(prefix)
            })
            .collect()
    };
    let routes = FamilyRoutes {
        included: parse(included)?,
        excluded: parse(excluded)?,
    };
    ensure!(
        routes
            .included
            .iter()
            .all(|prefix| !routes.excluded.contains(prefix)),
        "a route is both included and excluded"
    );
    Ok(routes)
}

/// Adapter aliases are friendly names such as `Wi-Fi` or `Ethernet 2`.
pub fn valid_alias(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ALIAS_BYTES
        && name.trim() == name
        && !name.chars().any(char::is_control)
        && !name.eq_ignore_ascii_case(ADAPTER_NAME)
}

/// A canonical network prefix: host bits must be zero and no scope is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Prefix {
    pub address: IpAddr,
    pub length: u8,
}

impl Prefix {
    pub fn is_default(self) -> bool {
        self.length == 0
    }

    pub fn is_loopback(self) -> bool {
        self.address.is_loopback()
    }

    pub fn max_length(address: IpAddr) -> u8 {
        if address.is_ipv4() { 32 } else { 128 }
    }
}

impl FromStr for Prefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let Some((address, length)) = value.split_once('/') else {
            bail!("invalid route prefix");
        };
        let address: IpAddr = address.parse().context("invalid route prefix")?;
        let length: u8 = length.parse().context("invalid route prefix")?;
        ensure!(
            length <= Self::max_length(address),
            "invalid route prefix length"
        );
        let host_bits_clear = match address {
            IpAddr::V4(v4) => u32::from(v4).checked_shl(u32::from(length)).unwrap_or(0) == 0,
            IpAddr::V6(v6) => u128::from(v6).checked_shl(u32::from(length)).unwrap_or(0) == 0,
        };
        ensure!(host_bits_clear, "route prefix has host bits set");
        Ok(Self { address, length })
    }
}

impl TryFrom<String> for Prefix {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<Prefix> for String {
    fn from(value: Prefix) -> Self {
        value.to_string()
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn plan_value() -> serde_json::Value {
        json!({
            "schema_version": 1,
            "mtu": 1500,
            "ipv4_address": "198.18.0.1/15",
            "ipv6_address": "fd00:6152::1/64",
            "physical_interface": "Ethernet 2",
            "dns_server": "198.18.0.2",
            "capture_plan": {
                "ipv4": {
                    "default_route": "0.0.0.0/0",
                    "included_routes": ["0.0.0.0/0", "192.0.2.0/24"],
                    "excluded_routes": ["198.51.100.0/24", "127.0.0.0/8"]
                },
                "ipv6": {
                    "mode": "auto",
                    "default_route": "::/0",
                    "included_routes": [],
                    "excluded_routes": ["2001:db8::/32"]
                },
                "network_scope": {"include_all_networks": false, "include_local_networks": false},
                "gateway": {"restricted_to_lan": true}
            }
        })
    }

    #[test]
    fn plans_from_core_validate_and_tampering_fails_closed() {
        let plan = TunPlan::parse(plan_value()).unwrap();
        assert_eq!(plan.ipv4_routes().unwrap().included.len(), 2);
        let tamper = [
            ("/mtu", json!(9000)),
            ("/ipv4_address", json!("203.0.113.1/24")),
            ("/dns_server", json!("203.0.113.53")),
            ("/physical_interface", json!("Spike")),
            ("/physical_interface", json!(" Wi-Fi")),
            ("/physical_interface", json!("")),
            (
                "/capture_plan/network_scope/include_all_networks",
                json!(true),
            ),
            ("/capture_plan/ipv4/default_route", json!("192.0.2.0/24")),
            (
                "/capture_plan/ipv4/included_routes",
                json!(["192.0.2.1/24"]),
            ),
            (
                "/capture_plan/ipv4/included_routes",
                json!(["2001:db8::/32"]),
            ),
            (
                "/capture_plan/ipv4/included_routes",
                json!(["198.51.100.0/24"]),
            ),
            ("/capture_plan/ipv6/mode", json!("off")),
        ];
        for (pointer, value) in tamper {
            let mut tampered = plan_value();
            *tampered.pointer_mut(pointer).unwrap() = value;
            assert!(TunPlan::parse(tampered).is_err(), "{pointer}");
        }
        let mut extra = plan_value();
        extra["helper"] = json!(true);
        assert!(TunPlan::parse(extra).is_err());
    }

    #[test]
    fn prefixes_are_canonical_and_reject_scopes() {
        let prefix: Prefix = "2001:0db8:0::/32".parse().unwrap();
        assert_eq!(prefix.to_string(), "2001:db8::/32");
        for invalid in [
            "fe80::%3/64",
            "192.0.2.0/33",
            "192.0.2.0",
            "192.0.2.1/24",
            "x/8",
        ] {
            assert!(invalid.parse::<Prefix>().is_err(), "{invalid}");
        }
        assert!("0.0.0.0/0".parse::<Prefix>().unwrap().is_default());
        assert!("::/0".parse::<Prefix>().unwrap().is_default());
    }
}
