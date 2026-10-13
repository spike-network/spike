//! Shared subnet identity and matching for rules, groups and per-network settings.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubnetNetworkType {
    Wifi,
    Wired,
    Cellular,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubnetNetwork {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub routers: Vec<IpAddr>,
    pub network_type: Option<SubnetNetworkType>,
    pub mccmnc: Option<String>,
    pub cellular_radio: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubnetExpression {
    Ssid(String),
    Bssid(String),
    Router(IpAddr),
    Type(SubnetNetworkType),
    MccMnc(String),
    Bare(String),
}

impl SubnetExpression {
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        if value.is_empty() {
            return Err("subnet expression is empty".into());
        }
        let (kind, argument) = value
            .split_once(':')
            .map_or(("", value), |(kind, argument)| {
                (kind.trim(), argument.trim())
            });
        match kind.to_ascii_uppercase().as_str() {
            "" => Ok(Self::Bare(argument.to_string())),
            "SSID" if !argument.is_empty() => Ok(Self::Ssid(argument.to_string())),
            "BSSID" if !argument.is_empty() => Ok(Self::Bssid(argument.to_string())),
            "ROUTER" => argument
                .parse::<IpAddr>()
                .map(Self::Router)
                .map_err(|_| format!("ROUTER expression `{value}` requires an IP address")),
            "TYPE" => match argument.to_ascii_uppercase().as_str() {
                "WIFI" => Ok(Self::Type(SubnetNetworkType::Wifi)),
                "WIRED" => Ok(Self::Type(SubnetNetworkType::Wired)),
                "CELLULAR" => Ok(Self::Type(SubnetNetworkType::Cellular)),
                _ => Err(format!(
                    "TYPE expression `{value}` expects WIFI, WIRED, or CELLULAR"
                )),
            },
            "MCCMNC"
                if !argument.is_empty() && argument.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Ok(Self::MccMnc(argument.to_string()))
            }
            "MCCMNC" => Err(format!(
                "MCCMNC expression `{value}` requires decimal carrier digits"
            )),
            _ => Err(format!("unknown subnet expression `{value}`")),
        }
    }

    pub fn matches(&self, network: &SubnetNetwork) -> bool {
        match self {
            Self::Ssid(pattern) => network
                .ssid
                .as_deref()
                .is_some_and(|ssid| glob_match(pattern, ssid, false)),
            Self::Bssid(pattern) => network
                .bssid
                .as_deref()
                .is_some_and(|bssid| glob_match(pattern, bssid, true)),
            Self::Router(expected) => network.routers.contains(expected),
            Self::Type(expected) => network.network_type == Some(*expected),
            Self::MccMnc(expected) => {
                network.network_type != Some(SubnetNetworkType::Wifi)
                    && network.mccmnc.as_deref() == Some(expected)
            }
            Self::Bare(pattern) => {
                let ssid = network.ssid.as_deref().is_some_and(|ssid| {
                    if pattern.contains(['*', '?']) {
                        glob_match(pattern, ssid, false)
                    } else {
                        pattern == ssid
                    }
                });
                let bssid = network
                    .bssid
                    .as_deref()
                    .is_some_and(|bssid| pattern.eq_ignore_ascii_case(bssid));
                let router = network
                    .routers
                    .iter()
                    .any(|router| pattern == &router.to_string());
                ssid || bssid || router
            }
        }
    }
}

fn glob_match(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    let pattern = pattern.chars().collect::<Vec<_>>();
    let text = text.chars().collect::<Vec<_>>();
    let equal = |left: char, right: char| {
        left == right || (ascii_case_insensitive && left.eq_ignore_ascii_case(&right))
    };
    let (mut pattern_index, mut text_index) = (0, 0);
    let (mut star, mut star_text) = (None, 0);
    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?' || equal(pattern[pattern_index], text[text_index]))
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star = Some(pattern_index);
            star_text = text_index;
            pattern_index += 1;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}
