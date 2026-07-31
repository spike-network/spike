//! Typed `[General]` settings consumed by the runtime.
//!
//! Schema recognition lives in `profile::general`; this module turns known keys
//! into values the data plane actually uses. Unimplemented keys are still
//! accepted by the profile whitelist and simply ignored here until wired.

use crate::profile::{Entry, Profile};
use std::net::IpAddr;
use std::time::Duration;
use tracing::warn;

/// Surge `loglevel` values → tracing filter directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Verbose,
    #[default]
    Info,
    Notify,
    Warning,
}

impl LogLevel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "verbose" => Some(Self::Verbose),
            "info" => Some(Self::Info),
            "notify" => Some(Self::Notify),
            "warning" | "warn" => Some(Self::Warning),
            _ => None,
        }
    }

    /// EnvFilter directive when `RUST_LOG` is unset.
    pub fn env_filter(&self) -> &'static str {
        match self {
            // verbose: full debug for spike crates
            Self::Verbose => "spike=debug,warn",
            Self::Info => "info",
            // notify ≈ info but quieter on noisy deps
            Self::Notify => "spike=info,warn",
            Self::Warning => "warn",
        }
    }
}

/// One `skip-proxy` pattern (host, domain suffix, or CIDR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipPattern {
    /// Exact hostname (case-insensitive), e.g. `localhost`.
    Exact(String),
    /// Domain suffix: `*.local` or bare `local` style suffix match on labels.
    /// Stored without leading `*.`
    DomainSuffix(String),
    /// IPv4/IPv6 CIDR, e.g. `192.168.0.0/16`.
    Cidr { addr: IpAddr, prefix: u8 },
    /// Single IP address.
    Ip(IpAddr),
}

impl SkipPattern {
    pub fn parse(token: &str) -> Option<Self> {
        let t = token.trim();
        if t.is_empty() {
            return None;
        }
        // CIDR
        if let Some((ip, pref)) = t.split_once('/') {
            if let (Ok(addr), Ok(prefix)) = (ip.trim().parse::<IpAddr>(), pref.trim().parse::<u8>())
            {
                let max = if addr.is_ipv4() { 32 } else { 128 };
                if prefix <= max {
                    return Some(Self::Cidr { addr, prefix });
                }
            }
        }
        // Bare IP
        if let Ok(ip) = t.parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        // Wildcard domain: *.example.com or *.local
        if let Some(rest) = t.strip_prefix("*.") {
            let rest = rest.trim_end_matches('.').to_ascii_lowercase();
            if !rest.is_empty() {
                return Some(Self::DomainSuffix(rest));
            }
        }
        // Exact host / domain
        Some(Self::Exact(t.trim_end_matches('.').to_ascii_lowercase()))
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.');
        match self {
            Self::Exact(e) => host.eq_ignore_ascii_case(e),
            Self::DomainSuffix(suf) => {
                let h = host.to_ascii_lowercase();
                h == *suf
                    || h.ends_with(&format!(".{suf}"))
            }
            Self::Ip(ip) => host
                .parse::<IpAddr>()
                .map(|h| h == *ip)
                .unwrap_or(false),
            Self::Cidr { addr, prefix } => host
                .parse::<IpAddr>()
                .map(|h| ip_in_cidr(h, *addr, *prefix))
                .unwrap_or(false),
        }
    }
}

fn ip_in_cidr(host: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (host, network) {
        (IpAddr::V4(h), IpAddr::V4(n)) => {
            let h = u32::from(h);
            let n = u32::from(n);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix.min(32));
            (h & mask) == (n & mask)
        }
        (IpAddr::V6(h), IpAddr::V6(n)) => {
            let h = u128::from(h);
            let n = u128::from(n);
            if prefix == 0 {
                return true;
            }
            let shift = 128 - prefix.min(128) as u32;
            let mask = if shift == 128 {
                0
            } else {
                u128::MAX << shift
            };
            (h & mask) == (n & mask)
        }
        _ => false,
    }
}

/// Runtime view of `[General]`.
#[derive(Debug, Clone)]
pub struct GeneralSettings {
    pub loglevel: LogLevel,
    /// Hosts that bypass rule matching and go DIRECT (Surge system proxy list).
    pub skip_proxy: Vec<SkipPattern>,
    /// When true, single-label hostnames (no `.`) go DIRECT.
    pub exclude_simple_hostnames: bool,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            loglevel: LogLevel::Info,
            skip_proxy: Vec::new(),
            exclude_simple_hostnames: false,
        }
    }
}

impl GeneralSettings {
    pub fn from_profile(profile: &Profile) -> Self {
        let mut s = Self::default();
        let Some(section) = profile.first_section("General") else {
            return s;
        };
        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            let v = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "loglevel" => {
                    if let Some(level) = LogLevel::parse(v) {
                        s.loglevel = level;
                    } else {
                        warn!(value = %v, "unknown [General] loglevel; using info");
                    }
                }
                "skip-proxy" => {
                    s.skip_proxy = parse_skip_proxy_list(v);
                }
                "exclude-simple-hostnames" => {
                    if let Some(b) = parse_bool(v) {
                        s.exclude_simple_hostnames = b;
                    }
                }
                _ => {}
            }
        }
        s
    }

    /// Pre-rule policy override. Returns `Some("DIRECT")` when the host is in
    /// `skip-proxy` or is a simple hostname with that option enabled.
    pub fn pre_rule_policy(&self, host: &str) -> Option<&'static str> {
        if self.matches_skip_proxy(host) {
            return Some("DIRECT");
        }
        if self.exclude_simple_hostnames && is_simple_hostname(host) {
            return Some("DIRECT");
        }
        None
    }

    pub fn matches_skip_proxy(&self, host: &str) -> bool {
        self.skip_proxy.iter().any(|p| p.matches(host))
    }
}

/// True for single-label names like `router` / `nas` (no dots, not an IP).
fn is_simple_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() || h.contains('.') || h.contains(':') {
        return false;
    }
    // IPs never count as simple hostnames
    if h.parse::<IpAddr>().is_ok() {
        return false;
    }
    true
}

fn parse_skip_proxy_list(v: &str) -> Vec<SkipPattern> {
    v.split(',')
        .filter_map(SkipPattern::parse)
        .collect()
}

/// Shared helpers for duration/bool parsing used by later General options.
pub(crate) fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

#[allow(dead_code)]
pub(crate) fn parse_duration_secs(v: &str) -> Option<Duration> {
    let t = v.trim();
    if let Ok(secs) = t.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    // fractional seconds (e.g. test-timeout = 0.5)
    if let Ok(f) = t.parse::<f64>() {
        if f >= 0.0 && f.is_finite() {
            return Some(Duration::from_secs_f64(f));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn loglevel_from_profile() {
        let p = parse_str(
            "[General]\nloglevel = warning\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Warning);
        assert_eq!(g.loglevel.env_filter(), "warn");
    }

    #[test]
    fn loglevel_default() {
        let p = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Info);
    }

    #[test]
    fn skip_proxy_match() {
        let p = parse_str(
            "[General]\nskip-proxy = 127.0.0.1, 192.168.0.0/16, localhost, *.local, *.cn\n[Rule]\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.pre_rule_policy("127.0.0.1"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("192.168.1.20"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("localhost"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("printer.local"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("www.baidu.cn"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("example.com"), None);
    }

    #[test]
    fn exclude_simple_hostnames() {
        let p = parse_str(
            "[General]\nexclude-simple-hostnames = true\n[Rule]\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert!(g.exclude_simple_hostnames);
        assert_eq!(g.pre_rule_policy("router"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("nas"), Some("DIRECT"));
        assert_eq!(g.pre_rule_policy("example.com"), None);
        assert_eq!(g.pre_rule_policy("127.0.0.1"), None);
    }
}
