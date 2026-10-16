//! A resolver view captured before the host redirects DNS to Spike.
//! Never reconstruct this view from the managed stub during a profile reload.
#![cfg_attr(not(any(target_os = "macos", windows, test)), allow(dead_code))]

use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, SocketAddr};

const MAX_RESOLVERS: usize = 256;
const MAX_SERVERS: usize = 16;
const MAX_SEARCH_DOMAINS: usize = 32;
pub(super) const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::adapters;

/// One adapter's DNS settings as Windows reports them.
#[cfg(any(windows, test))]
#[derive(Debug, Clone)]
pub(super) struct AdapterDns {
    pub alias: String,
    /// `ip` or `ip%scope`, in the adapter's order.
    pub servers: Vec<String>,
    pub suffix: Option<String>,
    pub order: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolverEndpoint {
    pub address: SocketAddr,
    pub interface: Option<String>,
    pub zone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SystemResolver {
    pub domain: Option<String>,
    pub search: Vec<String>,
    pub endpoints: Vec<ResolverEndpoint>,
    pub interface: Option<String>,
    pub order: u32,
    pub scoped: bool,
    pub multicast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SystemDnsSnapshot {
    resolvers: Vec<SystemResolver>,
}

#[derive(Default)]
struct PendingResolver {
    domain: Option<String>,
    search: Vec<String>,
    servers: Vec<String>,
    interface: Option<String>,
    order: Option<u32>,
    port: Option<u16>,
    scoped: bool,
    multicast: bool,
}

impl PendingResolver {
    fn finish(self) -> Result<SystemResolver> {
        ensure!(
            self.servers.len() <= MAX_SERVERS,
            "too many system DNS servers"
        );
        let mut endpoints = Vec::new();
        for raw in self.servers {
            let (ip, zone) = match raw.split_once('%') {
                Some((ip, zone)) => {
                    ensure!(!zone.is_empty() && !zone.contains('%'), "invalid DNS scope");
                    (ip, Some(zone.to_string()))
                }
                None => (raw.as_str(), None),
            };
            let ip: IpAddr = ip.parse().context("invalid system nameserver")?;
            // A stale/competing Spike resolver is not a usable physical upstream.
            // Preserve the resolver record even when it has no endpoints: a
            // matching split domain must fail closed, not leak to a public one.
            if !safe_upstream(ip) {
                continue;
            }
            ensure!(zone.is_none() || ip.is_ipv6(), "IPv4 DNS server has a zone");
            let endpoint = ResolverEndpoint {
                address: SocketAddr::new(ip, self.port.unwrap_or(53)),
                interface: self.interface.clone(),
                zone,
            };
            if !endpoints.contains(&endpoint) {
                endpoints.push(endpoint);
            }
        }
        Ok(SystemResolver {
            domain: self.domain,
            search: self.search,
            endpoints,
            interface: self.interface,
            order: self.order.unwrap_or(200_000),
            scoped: self.scoped,
            multicast: self.multicast,
        })
    }
}

pub(super) fn safe_upstream(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return safe_upstream(IpAddr::V4(v4));
            }
            ip.segments()[..4] != [0xfd00, 0x6152, 0, 0]
        }
    }
}

fn domain(value: &str) -> Result<String> {
    let value = value.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))),
        "invalid system DNS domain"
    );
    Ok(value)
}

fn matches_domain(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

impl SystemDnsSnapshot {
    /// Parse scutil's resolver blocks, including supplemental domains and IPv6
    /// scopes. No DNS lookup or interface mutation occurs while parsing.
    pub(super) fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= MAX_SNAPSHOT_BYTES,
            "system DNS snapshot is too large"
        );
        let mut resolvers = Vec::new();
        let mut pending: Option<PendingResolver> = None;
        let mut scoped_section = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with("DNS configuration") {
                if let Some(previous) = pending.take() {
                    resolvers.push(previous.finish()?);
                }
                // Service-specific resolvers are not default unscoped resolvers.
                scoped_section = line.contains("scoped") || line.contains("service-specific");
                continue;
            }
            if line.starts_with("resolver #") {
                if let Some(previous) = pending.take() {
                    resolvers.push(previous.finish()?);
                }
                ensure!(
                    resolvers.len() < MAX_RESOLVERS,
                    "too many system DNS resolvers"
                );
                pending = Some(PendingResolver {
                    scoped: scoped_section,
                    ..Default::default()
                });
                continue;
            }
            let Some(current) = pending.as_mut() else {
                continue;
            };
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            match key {
                "domain" => {
                    current.domain = if value == "." {
                        None
                    } else {
                        Some(domain(value)?)
                    }
                }
                "order" => current.order = Some(value.parse().context("invalid DNS order")?),
                "port" => {
                    let port = value.parse().context("invalid DNS port")?;
                    ensure!(port != 0, "zero DNS port");
                    current.port = Some(port);
                }
                "options" => current.multicast = value.split_whitespace().any(|v| v == "mdns"),
                "flags" => current.scoped |= value.split(',').any(|v| v.trim() == "Scoped"),
                "if_index" => {
                    if let Some((_, tail)) = value.split_once('(') {
                        let name = tail.trim_end_matches(')');
                        ensure!(
                            !name.is_empty()
                                && name.len() < 64
                                && name.bytes().all(|b| b.is_ascii_alphanumeric()
                                    || matches!(b, b'_' | b'-' | b'.')),
                            "invalid DNS interface"
                        );
                        current.interface = Some(name.to_string());
                    }
                }
                _ if key.starts_with("nameserver[") => {
                    ensure!(current.servers.len() < MAX_SERVERS, "too many DNS servers");
                    current.servers.push(value.to_string());
                }
                _ if key.starts_with("search domain[") => {
                    ensure!(
                        current.search.len() < MAX_SEARCH_DOMAINS,
                        "too many search domains"
                    );
                    let value = domain(value)?;
                    if !current.search.contains(&value) {
                        current.search.push(value);
                    }
                }
                _ => {}
            }
        }
        if let Some(previous) = pending {
            resolvers.push(previous.finish()?);
        }
        Ok(Self { resolvers })
    }

    pub(super) fn resolver(&self, name: &str, physical: &str) -> Result<&SystemResolver> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let choose = |scoped: bool| {
            self.resolvers
                .iter()
                .filter(|r| r.scoped == scoped)
                .filter(|r| !scoped || r.interface.as_deref() == Some(physical))
                .filter(|r| r.domain.as_deref().is_none_or(|d| matches_domain(&name, d)))
                // Longest domain wins. A failed split resolver never falls back
                // to the default resolver and leaks a private query.
                .min_by_key(|r| {
                    (
                        std::cmp::Reverse(r.domain.as_ref().map_or(0, String::len)),
                        r.order,
                    )
                })
        };
        choose(false)
            .or_else(|| choose(true))
            .context("no matching pre-capture system resolver")
    }

    /// A policy with dns-follow-interface must not borrow another link's
    /// scoped default or split DNS server. Keep ordinary system selection
    /// separate from interface-scoped selection.
    pub(super) fn scoped_resolver(&self, name: &str, interface: &str) -> Result<&SystemResolver> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.resolvers
            .iter()
            .filter(|r| {
                r.interface
                    .as_deref()
                    .is_none_or(|value| value == interface)
            })
            .filter(|r| !r.scoped || r.interface.as_deref() == Some(interface))
            .filter(|r| r.domain.as_deref().is_none_or(|d| matches_domain(&name, d)))
            .min_by_key(|r| {
                (
                    std::cmp::Reverse(r.domain.as_ref().map_or(0, String::len)),
                    !r.scoped,
                    r.order,
                )
            })
            .context("no pre-capture resolver for the selected interface")
    }

    /// Windows keeps DNS per adapter. The physical outlet supplies the default
    /// resolver; every other adapter serves only lookups scoped to it, so a
    /// policy bound elsewhere never borrows the outlet's servers.
    #[cfg(any(windows, test))]
    pub(super) fn from_adapters(adapters: Vec<AdapterDns>, physical: &str) -> Result<Self> {
        ensure!(
            adapters.len() <= MAX_RESOLVERS,
            "too many system DNS resolvers"
        );
        let resolvers = adapters
            .into_iter()
            .map(|adapter| {
                let mut servers = adapter.servers;
                servers.truncate(MAX_SERVERS);
                PendingResolver {
                    // Suffixes are free-form; an unusable one only loses
                    // search expansion.
                    search: adapter
                        .suffix
                        .and_then(|suffix| domain(&suffix).ok())
                        .into_iter()
                        .collect(),
                    servers,
                    scoped: adapter.alias != physical,
                    interface: Some(adapter.alias),
                    order: Some(adapter.order),
                    ..Default::default()
                }
                .finish()
            })
            .collect::<Result<_>>()?;
        Ok(Self { resolvers })
    }

    #[cfg(test)]
    pub(super) fn is_multicast(&self, name: &str, physical: &str) -> bool {
        self.resolver(name, physical).is_ok_and(|r| r.multicast)
    }

    pub(super) fn has_unicast_default(&self, physical: &str) -> bool {
        self.resolver(".", physical)
            .is_ok_and(|r| !r.multicast && !r.endpoints.is_empty())
    }
}

/// Names to query for `name`: a relative single-label name tries each search
/// domain before itself; dotted or absolute names are queried as given.
pub(super) fn search_names<'a>(
    name: &str,
    resolver: impl FnOnce(&str) -> Result<&'a SystemResolver>,
) -> Result<Vec<String>> {
    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
    if name.ends_with('.') || normalized.contains('.') {
        return Ok(vec![normalized]);
    }
    let mut names = resolver(&normalized)?
        .search
        .iter()
        .map(|suffix| format!("{normalized}.{suffix}"))
        .filter(|candidate| candidate.len() <= 253)
        .collect::<Vec<_>>();
    names.push(normalized);
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CONFIG: &str = "DNS configuration\n\
resolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 192.0.2.53\n  if_index : 4 (en0)\n  order : 200000\n\
resolver #2\n  domain : corp.example\n  nameserver[0] : 10.0.0.53\n  if_index : 8 (utun8)\n  order : 100000\n\
resolver #3\n  domain : local\n  options : mdns\n  order : 300000\n\
DNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 203.0.113.53\n if_index : 7 (en7)\n";

    #[test]
    fn selects_split_resolver_without_mixing_public_servers() {
        let view = SystemDnsSnapshot::parse(CONFIG).unwrap();
        let selected = view.resolver("host.corp.example.", "en0").unwrap();
        assert_eq!(selected.endpoints.len(), 1);
        assert_eq!(
            selected.endpoints[0].address,
            "10.0.0.53:53".parse().unwrap()
        );
        assert_eq!(selected.endpoints[0].interface.as_deref(), Some("utun8"));
        assert_eq!(
            view.resolver("notcorp.example", "en0").unwrap().endpoints[0].address,
            "192.0.2.53:53".parse().unwrap()
        );
    }

    #[test]
    fn ignores_other_interface_scoped_defaults() {
        let view = SystemDnsSnapshot::parse(CONFIG).unwrap();
        assert_eq!(
            view.resolver("public.example", "en0").unwrap().endpoints[0].address,
            "192.0.2.53:53".parse().unwrap()
        );
    }

    #[test]
    fn explicitly_bound_dns_uses_that_interfaces_scoped_default() {
        let view = SystemDnsSnapshot::parse(CONFIG).unwrap();
        let resolver = view.scoped_resolver("public.example", "en7").unwrap();
        assert_eq!(
            resolver.endpoints[0].address,
            "203.0.113.53:53".parse().unwrap()
        );
        assert!(view.scoped_resolver("public.example", "missing0").is_err());
    }

    #[test]
    fn preserves_search_domains_and_absolute_names() {
        let view = SystemDnsSnapshot::parse(CONFIG).unwrap();
        assert_eq!(
            search_names("printer", |name| view.resolver(name, "en0")).unwrap(),
            ["printer.corp.example", "printer"]
        );
        assert_eq!(
            search_names("printer.", |name| view.resolver(name, "en0")).unwrap(),
            ["printer"]
        );
    }

    #[test]
    fn preserves_link_local_zone_without_dropping_it() {
        let view = SystemDnsSnapshot::parse(
            "resolver #1\n nameserver[0] : fe80::1%en0\n if_index : 4 (en0)\n",
        )
        .unwrap();
        let endpoint = &view.resolver("example.com", "en0").unwrap().endpoints[0];
        assert_eq!(endpoint.zone.as_deref(), Some("en0"));
        assert_eq!(endpoint.interface.as_deref(), Some("en0"));
    }

    #[test]
    fn does_not_fall_back_when_a_split_domain_only_contains_our_stub() {
        let view = SystemDnsSnapshot::parse(&CONFIG.replace("10.0.0.53", "198.18.0.2")).unwrap();
        assert!(
            view.resolver("host.corp.example", "en0")
                .unwrap()
                .endpoints
                .is_empty()
        );
        assert!(view.has_unicast_default("en0"));
    }

    #[test]
    fn identifies_multicast_without_using_the_stub() {
        let view = SystemDnsSnapshot::parse(CONFIG).unwrap();
        assert!(view.is_multicast("printer.local", "en0"));
        assert!(!view.is_multicast("printer.local.example", "en0"));
    }

    #[test]
    fn windows_adapters_scope_every_resolver_but_the_outlet() {
        let adapter = |alias: &str, servers: &[&str], suffix: Option<&str>| AdapterDns {
            alias: alias.into(),
            servers: servers.iter().map(|server| server.to_string()).collect(),
            suffix: suffix.map(Into::into),
            order: 25,
        };
        let view = SystemDnsSnapshot::from_adapters(
            vec![
                adapter("Wi-Fi", &["192.0.2.53", "fe80::1%12"], Some("home.example")),
                adapter("Ethernet 2", &["198.51.100.53"], Some("not a domain")),
                adapter("Spike", &["198.18.0.2"], None),
            ],
            "Wi-Fi",
        )
        .unwrap();
        let outlet = view.resolver("host.example.test", "Wi-Fi").unwrap();
        assert_eq!(outlet.interface.as_deref(), Some("Wi-Fi"));
        assert_eq!(outlet.search, ["home.example"]);
        assert_eq!(outlet.endpoints[1].zone.as_deref(), Some("12"));
        assert!(view.has_unicast_default("Wi-Fi"));
        let other = view
            .scoped_resolver("host.example.test", "Ethernet 2")
            .unwrap();
        assert_eq!(other.endpoints[0].address.ip().to_string(), "198.51.100.53");
        assert!(other.search.is_empty());
        assert!(
            view.scoped_resolver("host.example.test", "Spike")
                .unwrap()
                .endpoints
                .is_empty()
        );
        let unplugged = SystemDnsSnapshot::from_adapters(
            vec![adapter("Ethernet 2", &["198.51.100.53"], None)],
            "Wi-Fi",
        )
        .unwrap();
        assert!(!unplugged.has_unicast_default("Wi-Fi"));
    }

    #[test]
    fn bounds_and_rejects_malformed_snapshots() {
        assert!(
            !SystemDnsSnapshot::parse("")
                .unwrap()
                .has_unicast_default("en0")
        );
        assert!(SystemDnsSnapshot::parse("resolver #1\n nameserver[0] : invalid\n").is_err());
        assert!(SystemDnsSnapshot::parse(&"x".repeat(MAX_SNAPSHOT_BYTES + 1)).is_err());
        assert!(!safe_upstream("::ffff:198.18.0.2".parse().unwrap()));
        assert!(!safe_upstream("fd00:6152::2".parse().unwrap()));
    }
}
