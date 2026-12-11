//! Nameservers the tailnet cannot carry.
//!
//! The daemon drops a query to a nameserver no peer address, accepted subnet
//! route or selected exit node covers, and the lookup only ends at its
//! timeout. A `dns-server` outside the tailnet is therefore queried over the
//! device's own network instead. Split DNS nameservers, such as App Connector
//! DNS endpoints, are only reachable through the tailnet; the session names
//! those it cannot reach in its status and log until a route appears.

use super::SplitDnsRoute;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;
use tracing::{info, warn};

/// The daemon's own resolver, which needs no route.
const QUAD100_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
const QUAD100_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53));

pub(super) struct DnsReachability {
    custom: Vec<SocketAddr>,
    /// `dns-server` addresses no tailnet route covers.
    outside: RwLock<Vec<IpAddr>>,
    /// Split DNS nameservers no tailnet route covers.
    unreachable: RwLock<Vec<IpAddr>>,
}

impl DnsReachability {
    pub(super) fn new(custom: Vec<SocketAddr>) -> Self {
        Self {
            custom,
            outside: RwLock::new(Vec::new()),
            unreachable: RwLock::new(Vec::new()),
        }
    }

    pub(super) fn unreachable(&self) -> Vec<IpAddr> {
        self.unreachable
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Whether a `dns-server` is queried over the device's own network. Until
    /// the first daemon status, every server goes through the tailnet.
    pub(super) fn outside_tailnet(&self, server: IpAddr) -> bool {
        self.outside
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&canonical(server))
    }

    /// Recomputes both sets from a daemon status and logs when they change.
    pub(super) fn update(&self, status: &serde_json::Value, split_dns: &[SplitDnsRoute]) {
        let outside = unreachable_servers(status, self.custom.iter().map(SocketAddr::ip));
        {
            let mut stored = self
                .outside
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *stored != outside {
                if !outside.is_empty() {
                    info!(
                        servers = %join(&outside),
                        "Tailscale dns-server is outside the tailnet; querying it over the device's network"
                    );
                }
                *stored = outside;
            }
        }
        let servers = split_dns
            .iter()
            .flat_map(SplitDnsRoute::socket_resolvers)
            .map(|server| server.ip());
        let current = unreachable_servers(status, servers);
        let mut stored = self
            .unreachable
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *stored == current {
            return;
        }
        if current.is_empty() {
            info!("Tailscale split DNS servers are reachable through the tailnet again");
        } else {
            warn!(
                servers = %join(&current),
                "Tailscale split DNS servers are not reachable through any peer, subnet route or exit node; queries to them will time out"
            );
        }
        *stored = current;
    }
}

pub(super) fn join(servers: &[IpAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Servers no route in `status` covers, deduplicated in first-seen order.
fn unreachable_servers(
    status: &serde_json::Value,
    servers: impl IntoIterator<Item = IpAddr>,
) -> Vec<IpAddr> {
    let routes = tailnet_routes(status);
    let mut unreachable = Vec::new();
    for server in servers {
        let server = canonical(server);
        if server == QUAD100_V4 || server == QUAD100_V6 || unreachable.contains(&server) {
            continue;
        }
        if !routes.iter().any(|route| route.contains(server)) {
            unreachable.push(server);
        }
    }
    unreachable
}

fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Every prefix the daemon routes into the tailnet: each peer's allowed IPs
/// (its addresses plus any accepted subnet routes), and everything when an
/// exit node is selected.
fn tailnet_routes(status: &serde_json::Value) -> Vec<Prefix> {
    let mut routes = Vec::new();
    let peers = status
        .get("Peer")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|peers| peers.values());
    for peer in peers {
        if peer.get("ExitNode").and_then(serde_json::Value::as_bool) == Some(true) {
            routes.push(Prefix::any(false));
            routes.push(Prefix::any(true));
        }
        let allowed = peer.get("AllowedIPs").and_then(serde_json::Value::as_array);
        let entries = allowed
            .or_else(|| {
                peer.get("TailscaleIPs")
                    .and_then(serde_json::Value::as_array)
            })
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter_map(Prefix::parse);
        routes.extend(entries);
    }
    routes
}

#[derive(Debug, Clone, Copy)]
struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    fn any(v6: bool) -> Self {
        Self {
            address: if v6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            },
            length: 0,
        }
    }

    fn parse(value: &str) -> Option<Self> {
        let (raw_address, mut length): (IpAddr, u8) = match value.trim().split_once('/') {
            Some((address, length)) => (address.parse().ok()?, length.parse().ok()?),
            None => {
                let address: IpAddr = value.trim().parse().ok()?;
                (address, if address.is_ipv4() { 32 } else { 128 })
            }
        };
        let raw_maximum = if raw_address.is_ipv4() { 32 } else { 128 };
        if length > raw_maximum {
            return None;
        }
        let address = canonical(raw_address);
        if raw_address.is_ipv6() && address.is_ipv4() {
            if length < 96 {
                return None;
            }
            length -= 96;
        }
        Some(Self { address, length })
    }

    fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.length))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.length))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn servers_outside_every_peer_route_are_unreachable() {
        let status = serde_json::json!({
            "Peer": {
                "a": {"TailscaleIPs": ["100.64.0.2", "fd7a:115c:a1e0::2"],
                      "AllowedIPs": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128", "10.20.0.0/16"]},
                "b": {"TailscaleIPs": ["100.64.0.3"]}
            }
        });
        let servers = [
            "100.64.0.2",
            "10.20.3.4",
            "100.64.0.3",
            "100.100.100.100",
            "fd7a:115c:a1e0::53",
            "192.0.2.53",
            "2001:db8::53",
            "192.0.2.53",
            "10.21.0.1",
        ]
        .map(ip);
        assert_eq!(
            unreachable_servers(&status, servers),
            [ip("192.0.2.53"), ip("2001:db8::53"), ip("10.21.0.1")]
        );
    }

    #[test]
    fn a_selected_exit_node_reaches_every_server() {
        let status = serde_json::json!({
            "Peer": {"exit": {"ExitNode": true, "TailscaleIPs": ["100.64.0.9"]}}
        });
        assert!(unreachable_servers(&status, [ip("192.0.2.53"), ip("2001:db8::53")]).is_empty());
        let offered = serde_json::json!({
            "Peer": {"exit": {"ExitNode": false, "ExitNodeOption": true, "TailscaleIPs": ["100.64.0.9"]}}
        });
        assert_eq!(
            unreachable_servers(&offered, [ip("192.0.2.53")]),
            [ip("192.0.2.53")]
        );
    }

    #[test]
    fn custom_servers_outside_the_tailnet_go_direct_and_only_split_dns_is_unreachable() {
        let reachability = DnsReachability::new(vec![
            "192.0.2.53:53".parse().unwrap(),
            "100.100.100.100:53".parse().unwrap(),
        ]);
        let split = [SplitDnsRoute {
            domain: "corp.example.test".into(),
            resolvers: vec![
                "198.51.100.53".into(),
                "https://dns.example.test/dns-query".into(),
            ],
        }];
        assert!(!reachability.outside_tailnet(ip("192.0.2.53")));
        reachability.update(&serde_json::json!({}), &split);
        assert!(reachability.outside_tailnet(ip("192.0.2.53")));
        assert!(reachability.outside_tailnet(ip("::ffff:192.0.2.53")));
        assert!(!reachability.outside_tailnet(ip("100.100.100.100")));
        assert_eq!(reachability.unreachable(), [ip("198.51.100.53")]);
        let routed = serde_json::json!({
            "Peer": {"router": {"AllowedIPs": ["192.0.2.0/24", "198.51.100.0/24"]}}
        });
        reachability.update(&routed, &split);
        assert!(!reachability.outside_tailnet(ip("192.0.2.53")));
        assert!(reachability.unreachable().is_empty());
        reachability.update(&serde_json::json!({}), &split);
        let exit = serde_json::json!({"Peer": {"exit": {"ExitNode": true}}});
        reachability.update(&exit, &split);
        assert!(!reachability.outside_tailnet(ip("192.0.2.53")));
    }

    #[test]
    fn prefixes_parse_and_match_by_family() {
        let prefix = Prefix::parse("10.0.0.0/8").unwrap();
        assert!(prefix.contains(ip("10.255.0.1")));
        assert!(!prefix.contains(ip("11.0.0.1")));
        assert!(!prefix.contains(ip("::a00:1")));
        assert!(Prefix::parse("10.0.0.0/33").is_none());
        assert!(
            Prefix::parse("2001:db8::/32")
                .unwrap()
                .contains(ip("2001:db8:1::1"))
        );
        assert!(Prefix::any(false).contains(ip("192.0.2.1")));

        let mapped = Prefix::parse("::ffff:192.0.2.0/120").unwrap();
        assert_eq!(mapped.length, 24);
        assert!(mapped.contains(ip("192.0.2.42")));
        assert!(!mapped.contains(ip("192.0.3.1")));
        let mapped_host = Prefix::parse("::ffff:192.0.2.9").unwrap();
        assert_eq!(mapped_host.length, 32);
        assert!(mapped_host.contains(ip("192.0.2.9")));
        assert!(Prefix::parse("::ffff:192.0.2.0/95").is_none());
        assert!(Prefix::parse("::ffff:192.0.2.0/129").is_none());
    }
}
