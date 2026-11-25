use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

/// Private editor fields; credential material must not enter diagnostics.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyListenerFields {
    pub address: String,
    pub credential: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyListenerRemoteAccess {
    Absent,
    Disabled,
    Enabled,
    Mixed,
}

/// Describe physical endpoints only, without resolving sources or host overrides.
pub fn proxy_listener_remote_access(
    protocol: ProxyListenProtocol,
    value: &str,
) -> Result<ProxyListenerRemoteAccess, &'static str> {
    let fields = proxy_listener_fields(protocol, value)?;
    let mut local = false;
    let mut remote = false;
    for field in fields {
        let address = parse_proxy_listen_addresses(&field.address, protocol.default_port())?[0];
        if address.ip().is_loopback() {
            local = true;
        } else {
            remote = true;
        }
    }
    Ok(match (local, remote) {
        (false, false) => ProxyListenerRemoteAccess::Absent,
        (true, false) => ProxyListenerRemoteAccess::Disabled,
        (false, true) => ProxyListenerRemoteAccess::Enabled,
        (true, true) => ProxyListenerRemoteAccess::Mixed,
    })
}

/// Convert only endpoints whose access scope changes. Preserve credentials,
/// address family, port omission, order and duplicates; never add a listener.
pub fn set_proxy_listener_remote_access(
    protocol: ProxyListenProtocol,
    baseline: &str,
    enabled: bool,
) -> Result<String, &'static str> {
    let mut fields = proxy_listener_fields(protocol, baseline)?;
    for field in &mut fields {
        let address = parse_proxy_listen_addresses(&field.address, protocol.default_port())?[0];
        if address.ip().is_loopback() != enabled {
            continue;
        }
        let ip = match (address.is_ipv4(), enabled) {
            (true, true) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            (true, false) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            (false, true) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            (false, false) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        field.address = if field.address.parse::<SocketAddr>().is_ok()
            || field.address.parse::<u16>().is_ok()
        {
            SocketAddr::new(ip, address.port()).to_string()
        } else if field.address.starts_with('[') {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
    }
    serialize_proxy_listener_fields(protocol, baseline, &fields)
}

pub fn proxy_listener_fields(
    protocol: ProxyListenProtocol,
    value: &str,
) -> Result<Vec<ProxyListenerFields>, &'static str> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    match protocol {
        ProxyListenProtocol::Http => {
            parse_http_proxy_listeners(value)?;
        }
        ProxyListenProtocol::Socks5 => {
            parse_proxy_listen_addresses(value, protocol.default_port())?;
        }
    }
    Ok(value
        .split(',')
        .map(|item| {
            let item = item.trim();
            let (credential, address) = item.split_once('@').unwrap_or(("", item));
            ProxyListenerFields {
                address: address.to_string(),
                credential: credential.to_string(),
            }
        })
        .collect())
}

pub fn serialize_proxy_listener_fields(
    protocol: ProxyListenProtocol,
    baseline: &str,
    listeners: &[ProxyListenerFields],
) -> Result<String, &'static str> {
    let original = proxy_listener_fields(protocol, baseline)?;
    if listeners == original {
        return Ok(baseline.to_string());
    }
    let mut entries = Vec::with_capacity(listeners.len());
    for listener in listeners {
        if listener.address.contains([',', '\r', '\n']) {
            return Err("each listener must contain one address on one line");
        }
        parse_proxy_listen_addresses(&listener.address, protocol.default_port())?;
        if matches!(protocol, ProxyListenProtocol::Socks5) && !listener.credential.is_empty() {
            return Err("SOCKS5 listener credentials are not supported");
        }
        if listener.credential != listener.credential.trim()
            || listener.credential.contains([',', '@', '\r', '\n'])
        {
            return Err("HTTP listener credentials contain an unsupported separator");
        }
        let address = listener.address.trim();
        entries.push(if listener.credential.is_empty() {
            address.to_string()
        } else {
            format!("{}@{address}", listener.credential)
        });
    }
    let value = entries.join(", ");
    if value.is_empty() {
        return Ok(value);
    }
    let key = match protocol {
        ProxyListenProtocol::Http => "http-listen",
        ProxyListenProtocol::Socks5 => "socks5-listen",
    };
    let parsed = crate::profile::parse_str(
        &format!("[General]\n{key} = {value}\n"),
        &crate::profile::ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| "listener configuration cannot be represented on one profile line")?;
    let mut kv_entries = parsed
        .sections
        .iter()
        .filter(|section| section.name == "General")
        .flat_map(|section| &section.entries)
        .filter_map(|entry| match entry {
            crate::profile::Entry::KeyValue {
                key,
                value,
                requirement,
                ..
            } => Some((key.as_str(), value.as_str(), requirement.as_deref())),
            _ => None,
        });
    let Some((parsed_key, parsed_value, parsed_requirement)) = kv_entries.next() else {
        return Err("listener configuration cannot be represented on one profile line");
    };
    if kv_entries.next().is_some()
        || parsed_key != key
        || parsed_value != value
        || parsed_requirement.is_some()
    {
        return Err("listener configuration cannot be represented on one profile line");
    }
    Ok(value)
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
    fn remote_access_classifies_physical_endpoints_without_returning_credentials() {
        for (value, expected) in [
            ("", ProxyListenerRemoteAccess::Absent),
            (
                "mock-secret@127.0.0.2, [::1]:18080,18081",
                ProxyListenerRemoteAccess::Disabled,
            ),
            (
                "mock-secret@0.0.0.0, [::],203.0.113.1:18080",
                ProxyListenerRemoteAccess::Enabled,
            ),
            (
                "127.0.0.1:18080,[::]:18081",
                ProxyListenerRemoteAccess::Mixed,
            ),
        ] {
            let result = proxy_listener_remote_access(ProxyListenProtocol::Http, value).unwrap();
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn remote_access_conversion_preserves_family_ports_credentials_and_duplicates() {
        let baseline = "mock-secret@127.0.0.2:18080, [::0001], ::1, 18081, 127.0.0.1, 127.0.0.1";
        let enabled =
            set_proxy_listener_remote_access(ProxyListenProtocol::Http, baseline, true).unwrap();
        assert_eq!(
            enabled,
            "mock-secret@0.0.0.0:18080, [::], ::, 0.0.0.0:18081, 0.0.0.0, 0.0.0.0"
        );
        let disabled =
            set_proxy_listener_remote_access(ProxyListenProtocol::Http, &enabled, false).unwrap();
        assert_eq!(
            disabled,
            "mock-secret@127.0.0.1:18080, [::1], ::1, 127.0.0.1:18081, 127.0.0.1, 127.0.0.1"
        );
        assert_eq!(
            parse_http_proxy_listeners(&enabled).unwrap()[0]
                .credential
                .as_deref(),
            Some("mock-secret")
        );
    }

    #[test]
    fn remote_access_conversion_keeps_existing_scope_and_absent_listeners_unchanged() {
        for protocol in [ProxyListenProtocol::Http, ProxyListenProtocol::Socks5] {
            for (value, enabled) in [
                ("", true),
                ("", false),
                (" 127.0.0.2:18080 , [::0001] ", false),
                (" 203.0.113.1:18080 , [::] ", true),
            ] {
                assert_eq!(
                    set_proxy_listener_remote_access(protocol, value, enabled).unwrap(),
                    value
                );
            }
        }
        assert_eq!(
            set_proxy_listener_remote_access(
                ProxyListenProtocol::Socks5,
                "203.0.113.1:18080, [::1]:18081",
                true
            )
            .unwrap(),
            "203.0.113.1:18080, [::]:18081"
        );
    }

    #[test]
    fn remote_access_conversion_rejects_invalid_or_unsupported_credentials_without_echoing() {
        for (protocol, value) in [
            (
                ProxyListenProtocol::Http,
                "mock-secret@proxy.example.test:18080",
            ),
            (ProxyListenProtocol::Socks5, "mock-secret@127.0.0.1"),
        ] {
            for enabled in [false, true] {
                let error = set_proxy_listener_remote_access(protocol, value, enabled).unwrap_err();
                assert!(!error.contains("mock-secret"));
            }
            assert!(proxy_listener_remote_access(protocol, value).is_err());
        }
    }

    #[test]
    fn listener_field_edits_preserve_baselines_and_keep_credentials_out_of_addresses() {
        let baseline = " mock-user:mock-pass@[::0001]:18080 ,127.0.0.1, mock-secret@18081 ";
        let mut fields = proxy_listener_fields(ProxyListenProtocol::Http, baseline).unwrap();
        assert_eq!(fields[0].address, "[::0001]:18080");
        assert_eq!(fields[0].credential, "mock-user:mock-pass");
        assert_eq!(
            serialize_proxy_listener_fields(ProxyListenProtocol::Http, baseline, &fields).unwrap(),
            baseline
        );
        fields[0].credential = "mock-updated".into();
        fields[1].address = " [::1]:18082 ".into();
        let value =
            serialize_proxy_listener_fields(ProxyListenProtocol::Http, baseline, &fields).unwrap();
        assert_eq!(
            value,
            "mock-updated@[::0001]:18080, [::1]:18082, mock-secret@18081"
        );
        assert_eq!(
            parse_http_proxy_listeners(&value).unwrap()[0]
                .credential
                .as_deref(),
            Some("mock-updated")
        );
        assert_eq!(
            serialize_proxy_listener_fields(ProxyListenProtocol::Http, baseline, &[]).unwrap(),
            ""
        );
        fields[0].credential.clear();
        let fields = &fields[..1];
        assert_eq!(
            serialize_proxy_listener_fields(ProxyListenProtocol::Socks5, "", fields).unwrap(),
            "[::0001]:18080"
        );
    }

    #[test]
    fn listener_field_serialization_checks_protocol_and_profile_roundtrip_without_echoing_secrets()
    {
        for credential in [
            "mock-secret@other",
            "mock-secret,other",
            "mock-secret\n",
            " mock-secret",
            "mock-secret # comment",
            "mock-secret #!MACOS-ONLY",
        ] {
            let fields = [ProxyListenerFields {
                address: "127.0.0.1".into(),
                credential: credential.into(),
            }];
            let error = serialize_proxy_listener_fields(ProxyListenProtocol::Http, "", &fields)
                .unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        let fields = [ProxyListenerFields {
            address: "127.0.0.1".into(),
            credential: "mock-secret".into(),
        }];
        assert!(serialize_proxy_listener_fields(ProxyListenProtocol::Socks5, "", &fields).is_err());
        assert!(
            proxy_listener_fields(ProxyListenProtocol::Socks5, "mock-secret@127.0.0.1").is_err()
        );
    }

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
