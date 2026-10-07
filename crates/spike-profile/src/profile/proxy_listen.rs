use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProxyListenProtocol {
    Http,
    Socks5,
}

impl ProxyListenProtocol {
    fn default_port(self) -> u16 {
        match self {
            Self::Http => 6152,
            Self::Socks5 => 6153,
        }
    }
}

/// Runtime-only listener data; credentials must not enter diagnostic output.
#[derive(Clone)]
pub struct HttpProxyListenEntry {
    pub address: SocketAddr,
    pub credential: Option<String>,
}

pub fn parse_http_proxy_listeners(value: &str) -> Result<Vec<HttpProxyListenEntry>, &'static str> {
    value
        .split(',')
        .map(|item| {
            let item = item.trim();
            let (credential, address) = match item.split_once('@') {
                Some(("", _)) => return Err("HTTP listener credentials must be non-empty"),
                Some((credential, address)) => (Some(credential.to_string()), address),
                None => (None, item),
            };
            let address = parse_proxy_listen_addresses(address, 6152)?[0];
            Ok(HttpProxyListenEntry {
                address,
                credential,
            })
        })
        .collect()
}

/// Physical editor entries, not effective listeners or normalized addresses.
pub fn proxy_listen_entries(
    protocol: ProxyListenProtocol,
    value: &str,
) -> Result<Vec<String>, &'static str> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    parse_proxy_listen_addresses(value, protocol.default_port())?;
    Ok(value
        .split(',')
        .map(|item| item.trim().to_string())
        .collect())
}

pub fn serialize_proxy_listen_entries(
    protocol: ProxyListenProtocol,
    baseline: &str,
    addresses: &[String],
) -> Result<String, &'static str> {
    let original = proxy_listen_entries(protocol, baseline)?;
    let mut entries = Vec::with_capacity(addresses.len());
    for address in addresses {
        if address.contains([',', '\r', '\n']) {
            return Err("each listener must contain one address on one line");
        }
        parse_proxy_listen_addresses(address, protocol.default_port())?;
        entries.push(address.trim().to_string());
    }
    if entries == original {
        return Ok(baseline.to_string());
    }
    Ok(entries.join(", "))
}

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
    fn http_listener_credentials_are_complete_and_address_editor_stays_address_only() {
        let entries = parse_http_proxy_listeners(
            " mock-user:mock-pass@127.0.0.1:18080, mock-secret@[::1], 18081 ",
        )
        .unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.address)
                .collect::<Vec<_>>(),
            [
                "127.0.0.1:18080".parse().unwrap(),
                "[::1]:6152".parse().unwrap(),
                "127.0.0.1:18081".parse().unwrap()
            ]
        );
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.credential.as_deref())
                .collect::<Vec<_>>(),
            [Some("mock-user:mock-pass"), Some("mock-secret"), None]
        );
        for value in [
            "@127.0.0.1",
            "mock-secret@proxy.example.test",
            "mock-secret@127.0.0.1,",
            "mock-secret@@127.0.0.1",
            "mock-secret@",
        ] {
            assert!(
                !parse_http_proxy_listeners(value)
                    .err()
                    .unwrap()
                    .contains("mock-secret")
            );
        }
        assert!(proxy_listen_entries(ProxyListenProtocol::Http, "mock-secret@127.0.0.1").is_err());
    }

    #[test]
    fn editor_preserves_unchanged_spelling_spacing_order_and_duplicates() {
        let baseline = " 127.0.0.1, [::0001]:18080 , 18081,127.0.0.1 ";
        let entries = proxy_listen_entries(ProxyListenProtocol::Http, baseline).unwrap();
        assert_eq!(
            entries,
            ["127.0.0.1", "[::0001]:18080", "18081", "127.0.0.1"]
        );
        assert_eq!(
            serialize_proxy_listen_entries(ProxyListenProtocol::Http, baseline, &entries).unwrap(),
            baseline
        );
        let mut edited = entries;
        edited[1] = " [::1]:18082 ".to_string();
        assert_eq!(
            serialize_proxy_listen_entries(ProxyListenProtocol::Http, baseline, &edited).unwrap(),
            "127.0.0.1, [::1]:18082, 18081, 127.0.0.1"
        );
    }

    #[test]
    fn editor_empty_entries_remove_the_declaration_and_do_not_mean_runtime_disabled() {
        assert!(
            proxy_listen_entries(ProxyListenProtocol::Socks5, "")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            serialize_proxy_listen_entries(ProxyListenProtocol::Socks5, "[::1]", &[]).unwrap(),
            ""
        );
        assert_eq!(
            serialize_proxy_listen_entries(ProxyListenProtocol::Http, "", &["127.0.0.1".into()])
                .unwrap(),
            "127.0.0.1"
        );
    }

    #[test]
    fn editor_rejects_multiple_addresses_in_one_row_and_private_invalid_input() {
        for address in [
            "",
            "127.0.0.1,127.0.0.2",
            "127.0.0.1\n",
            "proxy.example.test",
            "mock-secret@127.0.0.1",
        ] {
            let error =
                serialize_proxy_listen_entries(ProxyListenProtocol::Http, "", &[address.into()])
                    .unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        assert!(proxy_listen_entries(ProxyListenProtocol::Http, "127.0.0.1,").is_err());
    }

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
