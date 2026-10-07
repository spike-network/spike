use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Parse the address-only HTTP / SOCKS5 listener list without echoing input.
pub fn parse_proxy_listen_addresses(
    value: &str,
    default_port: u16,
) -> Result<Vec<SocketAddr>, &'static str> {
    value
        .split(',')
        .map(|item| {
            let item = item.trim();
            if item.contains('@') {
                return Err(
                    "per-listener credentials are not supported; use shared proxy authentication",
                );
            }
            if let Ok(address) = item.parse::<SocketAddr>() {
                return Ok(address);
            }
            if let Ok(ip) = item.parse::<IpAddr>() {
                return Ok(SocketAddr::new(ip, default_port));
            }
            if let Some(ip) = item.strip_prefix('[').and_then(|v| v.strip_suffix(']'))
                && let Ok(ip) = ip.parse::<Ipv6Addr>()
            {
                return Ok(SocketAddr::new(ip.into(), default_port));
            }
            // Keep the existing bare-port spelling for older profiles.
            if let Ok(port) = item.parse::<u16>() {
                return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
            }
            Err("expected an IPv4 or IPv6 literal with an optional port, or a legacy port")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ordered_ipv4_ipv6_and_legacy_ports() {
        assert_eq!(
            parse_proxy_listen_addresses(
                "127.0.0.1:18080, [::1]:18081, 127.0.0.2, [::1], ::1, 18082",
                6152
            )
            .unwrap(),
            [
                "127.0.0.1:18080",
                "[::1]:18081",
                "127.0.0.2:6152",
                "[::1]:6152",
                "[::1]:6152",
                "127.0.0.1:18082"
            ]
            .map(|v| v.parse::<SocketAddr>().unwrap()),
        );
        assert_eq!(
            parse_proxy_listen_addresses("::1", 6153).unwrap()[0].port(),
            6153
        );
    }

    #[test]
    fn rejects_invalid_or_empty_members_without_partial_success() {
        for value in [
            "",
            ",",
            "127.0.0.1:18080,",
            ",127.0.0.1",
            "127.0.0.1:18080,proxy.example.test:18081",
            "[::1]:65536",
            "[::1]:-1",
            "[::1]:",
            "127.0.0.1:abc",
            "[127.0.0.1]",
            "127.0.0.1:18080 127.0.0.1:18081",
        ] {
            assert!(
                parse_proxy_listen_addresses(value, 6152).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn credentials_fail_without_echoing_material() {
        let error = parse_proxy_listen_addresses("mock-secret@127.0.0.1:18080", 6152).unwrap_err();
        assert!(error.contains("credentials are not supported"));
        assert!(!error.contains("mock-secret"));
    }

    #[test]
    fn keeps_duplicates_and_ephemeral_ports_for_runtime_resolution() {
        let addresses = parse_proxy_listen_addresses("127.0.0.1:0,127.0.0.1:0", 6152).unwrap();
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0], addresses[1]);
        assert_eq!(addresses[0].port(), 0);
    }
}
