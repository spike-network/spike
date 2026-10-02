//! Native editor operations use the same parser as live WireGuard policies.

use super::{config_from_profile, parse_peer, split_peer_groups};
use crate::profile::{self, Entry, ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeerEditorDefinition {
    pub fields: BTreeMap<String, String>,
}

pub fn parse_wireguard_editor_peers(value: &str) -> Result<Vec<WireGuardPeerEditorDefinition>> {
    split_peer_groups(value)
        .map_err(|_| anyhow!("WireGuard peers must be parenthesized field lists"))?
        .into_iter()
        .map(|body| {
            parse_peer(&body).map_err(|_| anyhow!("Invalid WireGuard peer: check keys, endpoint, allowed-ips, keepalive and client-id"))?;
            let parsed = profile::parse_proxy_body(&format!("wireguard,{body}"))
                .map_err(|_| anyhow!("Invalid WireGuard peer fields"))?;
            Ok(WireGuardPeerEditorDefinition { fields: parsed.params.into_iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), value)).collect() })
        }).collect()
}

pub fn serialize_wireguard_editor_peers(peers: &[WireGuardPeerEditorDefinition]) -> Result<String> {
    ensure!(!peers.is_empty(), "WireGuard requires at least one peer");
    let bodies = peers
        .iter()
        .map(|peer| {
            ensure!(
                peer.fields.keys().all(|key| matches!(
                    key.as_str(),
                    "public-key"
                        | "preshared-key"
                        | "allowed-ips"
                        | "endpoint"
                        | "keepalive"
                        | "client-id"
                )),
                "Unknown WireGuard peer field"
            );
            ensure!(
                peer.fields
                    .values()
                    .all(|value| !value.contains(['\r', '\n', '\0'])),
                "WireGuard peer fields must be single-line text"
            );
            let body = peer
                .fields
                .iter()
                .map(|(key, value)| {
                    let encoded = profile::encode_profile_csv_token(value)
                        .map_err(|_| anyhow!("Invalid WireGuard peer field text"))?;
                    Ok(format!("{key}={encoded}"))
                })
                .collect::<Result<Vec<_>>>()?
                .join(", ");
            let encoded = format!("({body})");
            let decoded = parse_wireguard_editor_peers(&encoded)?;
            ensure!(
                decoded.len() == 1 && decoded[0].fields == peer.fields,
                "WireGuard peer fields cannot be represented without changing their meaning"
            );
            Ok(encoded)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(bodies.join(", "))
}

pub fn validate_wireguard_editor_source(source: &str, name: &str) -> Result<()> {
    // Also reject ambiguous headers and unresolved includes before the runtime
    // parser selects its first matching section.
    profile::wireguard_profile_entries(source, name).map_err(|error| anyhow!(error))?;
    let parsed = profile::parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Invalid WireGuard source syntax"))?;
    let section = parsed
        .sections_named("WireGuard")
        .find(|section| section.arg.as_deref() == Some(name))
        .ok_or_else(|| anyhow!("Missing WireGuard section"))?;
    for entry in &section.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        let valid = match key.to_ascii_lowercase().as_str() {
            "private-key" => super::parse_key(value, "private-key").is_ok_and(|key| key != [0; 32]),
            "self-ip" => value.trim().parse::<std::net::Ipv4Addr>().is_ok(),
            "self-ip-v6" => value.trim().parse::<std::net::Ipv6Addr>().is_ok(),
            "dns-server" => super::split_quoted_csv(value).is_ok_and(|values| {
                values
                    .iter()
                    .all(|value| super::parse_dns_server(value).is_ok())
            }),
            "prefer-ipv6" => super::parse_bool(value, "prefer-ipv6").is_ok(),
            "mtu" => value
                .trim()
                .parse::<usize>()
                .is_ok_and(|mtu| (super::MIN_MTU..=super::MAX_MTU).contains(&mtu)),
            "peer" => parse_wireguard_editor_peers(value).is_ok(),
            _ => return Err(anyhow!("Unknown WireGuard section field")),
        };
        // Never echo values or parser error chains: a secret may be pasted into
        // any field, including one that is normally public.
        ensure!(
            valid,
            "Invalid WireGuard {} field",
            key.to_ascii_lowercase()
        );
    }
    config_from_profile(&parsed, name).map_err(|_| anyhow!(
        "WireGuard requires one private key, a local tunnel address and at least one peer; DNS servers need a matching address family and peer route"
    ))?;
    Ok(())
}

pub fn update_wireguard_editor_source(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String> {
    let before =
        profile::wireguard_profile_entries(source, name).map_err(|error| anyhow!(error))?;
    ensure!(
        !changes
            .iter()
            .any(|change| declarations.iter().any(|declaration| before
                .iter()
                .any(|entry| entry.line == declaration.line
                    && entry.key.eq_ignore_ascii_case(&change.key)))),
        "WireGuard field cannot be edited in both forms at once"
    );
    // Declaration edits retain line counts; flat edits can remove lines or add
    // new fields, so apply them afterwards.
    let updated = profile::update_wireguard_profile_entry_values(source, name, declarations)
        .map_err(|error| anyhow!(error))?;
    let updated = profile::update_wireguard_profile_values(&updated, name, changes)
        .map_err(|error| anyhow!(error))?;
    validate_wireguard_editor_source(&updated, name)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> String {
        let key = "01".repeat(32);
        format!(
            "[WireGuard test]\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\npeer = (public-key={key}, allowed-ips=192.0.2.0/24, endpoint=wg.example.test:51820) # keep\r\npeer = (public-key={key}, allowed-ips=2001:db8::/32, endpoint=[2001:db8::1]:51820) #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT"
        )
    }

    #[test]
    fn validates_without_networking_and_retains_multiple_peers() {
        let source = source();
        validate_wireguard_editor_source(&source, "test").unwrap();
        let updated = update_wireguard_editor_source(
            &source,
            "test",
            &[ProfileValueChange {
                key: "mtu".into(),
                expected_value: "".into(),
                value: Some("1200".into()),
            }],
            &[],
        )
        .unwrap();
        assert_eq!(updated.matches("peer =").count(), 2);
        assert!(updated.contains("#!MACOS-ONLY\r\nmtu = 1200\r\n[Rule]"));
        assert_eq!(
            update_wireguard_editor_source(&source, "test", &[], &[]).unwrap(),
            source
        );
        let invalid = update_wireguard_editor_source(
            &source,
            "test",
            &[ProfileValueChange {
                key: "dns-server".into(),
                expected_value: "".into(),
                value: Some("198.51.100.1".into()),
            }],
            &[],
        );
        assert!(invalid.is_err());
    }

    #[test]
    fn peer_forms_roundtrip_all_fields_and_quote_cidrs() {
        let key = "02".repeat(32);
        let body = format!(
            "(public-key={key}, preshared-key={key}, allowed-ips=\"192.0.2.0/24,2001:db8::/32\", endpoint=[2001:db8::1]:51820, keepalive=25, client-id=1/2/3)"
        );
        let peers = parse_wireguard_editor_peers(&body).unwrap();
        let serialized = serialize_wireguard_editor_peers(&peers).unwrap();
        assert_eq!(
            parse_wireguard_editor_peers(&serialized).unwrap()[0].fields,
            peers[0].fields
        );
        assert!(serialized.contains("allowed-ips=\"192.0.2.0/24,2001:db8::/32\""));
    }

    #[test]
    fn errors_do_not_echo_secrets_even_in_public_fields() {
        for (field, value) in [
            ("private-key", "mock-secret"),
            ("self-ip", "mock-secret"),
            ("peer", "(endpoint=mock-secret)"),
        ] {
            let source = format!("[WireGuard test]\n{field}={value}\n");
            let error = validate_wireguard_editor_source(&source, "test")
                .unwrap_err()
                .to_string();
            assert!(!error.contains("mock-secret"));
        }
        let mut definition = WireGuardPeerEditorDefinition {
            fields: BTreeMap::new(),
        };
        definition
            .fields
            .insert("endpoint".into(), "mock-secret\n[Rule]".into());
        assert!(
            !serialize_wireguard_editor_peers(&[definition])
                .unwrap_err()
                .to_string()
                .contains("mock-secret")
        );
    }
}
