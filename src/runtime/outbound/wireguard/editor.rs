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
    #[serde(default)]
    pub parameters: Vec<(String, String)>,
}

pub fn parse_wireguard_editor_peers(value: &str) -> Result<Vec<WireGuardPeerEditorDefinition>> {
    split_peer_groups(value)
        .map_err(|_| anyhow!("WireGuard peers must be parenthesized field lists"))?
        .into_iter()
        .map(|body| {
            parse_peer(&body).map_err(|_| anyhow!("Invalid WireGuard peer: check keys, endpoint, allowed-ips, keepalive and client-id"))?;
            let parsed = profile::parse_proxy_body(&format!("wireguard,{body}"))
                .map_err(|_| anyhow!("Invalid WireGuard peer fields"))?;
            let mut fields = BTreeMap::new();
            // Runtime uses the first case-insensitive match in the sorted map;
            // exact-case duplicates have already taken their last value.
            for (key, value) in parsed.params {
                fields.entry(key.to_ascii_lowercase()).or_insert(value);
            }
            Ok(WireGuardPeerEditorDefinition { fields, parameters: parsed.ordered_params })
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
            let mut parameters = peer.parameters.clone();
            let keys: std::collections::BTreeSet<_> = parameters
                .iter()
                .map(|(key, _)| key.to_ascii_lowercase())
                .chain(peer.fields.keys().cloned())
                .collect();
            for key in keys {
                let selected_key = parameters
                    .iter()
                    .filter(|(existing, _)| existing.eq_ignore_ascii_case(&key))
                    .map(|(existing, _)| existing.clone())
                    .min();
                match peer.fields.get(&key) {
                    Some(value) => {
                        if let Some(selected) = selected_key {
                            let index = parameters
                                .iter()
                                .rposition(|(key, _)| *key == selected)
                                .expect("selected peer parameter");
                            parameters[index].1 = value.clone();
                        } else {
                            parameters.push((key, value.clone()));
                        }
                    }
                    None => parameters.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&key)),
                }
            }
            let body = parameters
                .iter()
                .map(|(key, value)| {
                    ensure!(
                        !key.contains(['\r', '\n', '\0']) && !value.contains(['\r', '\n', '\0']),
                        "WireGuard peer fields must be single-line text"
                    );
                    let encoded_key = profile::encode_profile_csv_token(key)
                        .map_err(|_| anyhow!("Invalid WireGuard peer field text"))?;
                    let encoded = profile::encode_profile_csv_token(value)
                        .map_err(|_| anyhow!("Invalid WireGuard peer field text"))?;
                    Ok(format!("{encoded_key}={encoded}"))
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
    validate_wireguard_editor_source_impl(source, name, true)
}

fn validate_wireguard_editor_source_impl(source: &str, name: &str, complete: bool) -> Result<()> {
    // Complete sources reject unresolved includes; fragments retain them for
    // validation against the bound, expanded configuration at publication.
    if complete {
        profile::wireguard_profile_entries(source, name)
    } else {
        profile::wireguard_fragment_entries(source, name)
    }
    .map_err(|error| anyhow!(error))?;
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
    if complete {
        config_from_profile(&parsed, name).map_err(|_| anyhow!(
        "WireGuard requires one private key, a local tunnel address and at least one peer; DNS servers need a matching address family and peer route"
        ))?;
    }
    Ok(())
}

pub fn validate_wireguard_editor_file(path: &std::path::Path, name: &str) -> Result<()> {
    let profile = profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| anyhow!("Invalid WireGuard profile sources"))?;
    validate_wireguard_editor_profile(&profile, name)
}

pub(crate) fn validate_wireguard_editor_profile(
    profile: &profile::Profile,
    name: &str,
) -> Result<()> {
    config_from_profile(profile, name).map_err(|_| anyhow!(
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
    update_wireguard_editor_source_impl(source, name, changes, declarations, true)
}

pub fn update_wireguard_editor_fragment(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String> {
    update_wireguard_editor_source_impl(source, name, changes, declarations, false)
}

fn update_wireguard_editor_source_impl(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    complete: bool,
) -> Result<String> {
    let before = if complete {
        profile::wireguard_profile_entries(source, name)
    } else {
        profile::wireguard_fragment_entries(source, name)
    }
    .map_err(|error| anyhow!(error))?;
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
    let updated = if complete {
        profile::update_wireguard_profile_entry_values(source, name, declarations)
    } else {
        profile::update_wireguard_fragment_entry_values(source, name, declarations)
    }
    .map_err(|error| anyhow!(error))?;
    let updated = if complete {
        profile::update_wireguard_profile_values(&updated, name, changes)
    } else {
        profile::update_wireguard_fragment_values(&updated, name, changes)
    }
    .map_err(|error| anyhow!(error))?;
    validate_wireguard_editor_source_impl(&updated, name, complete)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_updates_preserve_detached_content_without_approving_complete_source() {
        let source = "[WireGuard test]\r\nmtu = 1280 # keep\r\n#!include https://nodes.example.test/tunnel\r\n";
        let changes = [ProfileValueChange {
            key: "mtu".into(),
            expected_value: "1280".into(),
            value: Some("1300".into()),
        }];
        let updated = update_wireguard_editor_fragment(source, "test", &changes, &[]).unwrap();
        assert_eq!(updated, source.replace("1280", "1300"));
        assert!(update_wireguard_editor_source(source, "test", &changes, &[]).is_err());
        assert!(validate_wireguard_editor_source(&updated, "test").is_err());
        assert!(
            update_wireguard_editor_fragment(
                source,
                "test",
                &[ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("invalid".into())
                }],
                &[]
            )
            .is_err()
        );
        assert!(
            profile::wireguard_fragment_entries(&format!("{source}[WireGuard test]\n"), "test")
                .is_err()
        );
    }

    #[test]
    fn fragment_edits_validate_fields_and_complete_files_validate_merged_sources() {
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = Directory(std::env::temp_dir().join(format!(
                "spike-wireguard-fragment-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )));
        std::fs::create_dir(&directory.0).unwrap();
        let root = directory.0.join("Example.conf");
        let child = directory.0.join("Tunnel.dconf");
        let key = "01".repeat(32);
        std::fs::write(&root, format!("[WireGuard test]\nprivate-key = {key}\nself-ip = 192.0.2.2\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n")).unwrap();
        let original = format!(
            "[WireGuard other]\nmtu = 1200\n[WireGuard test]\nmtu = 1280 # keep\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n"
        );
        std::fs::write(&child, &original).unwrap();
        validate_wireguard_editor_file(&root, "test").unwrap();
        let changes = [ProfileValueChange {
            key: "mtu".into(),
            expected_value: "1280".into(),
            value: Some("1300".into()),
        }];
        assert!(update_wireguard_editor_source(&original, "test", &changes, &[]).is_err());
        let updated = update_wireguard_editor_fragment(&original, "test", &changes, &[]).unwrap();
        assert_eq!(updated, original.replace("mtu = 1280", "mtu = 1300"));
        std::fs::write(&child, &updated).unwrap();
        validate_wireguard_editor_file(&root, "test").unwrap();
        assert!(
            update_wireguard_editor_fragment(
                &updated,
                "test",
                &[ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1300".into(),
                    value: Some("1".into())
                }],
                &[]
            )
            .is_err()
        );
        let entries = profile::wireguard_profile_entries(&updated, "test").unwrap();
        let peer = entries.iter().find(|entry| entry.key == "peer").unwrap();
        let without_peer = update_wireguard_editor_fragment(
            &updated,
            "test",
            &[ProfileValueChange {
                key: "peer".into(),
                expected_value: peer.value.clone(),
                value: None,
            }],
            &[],
        )
        .unwrap();
        std::fs::write(&child, without_peer).unwrap();
        let error = validate_wireguard_editor_file(&root, "test")
            .unwrap_err()
            .to_string();
        assert!(!error.contains(&key));
        assert!(!error.contains("wg.example.test"));
        assert!(!error.contains(directory.0.to_str().unwrap()));
    }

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
            parameters: Vec::new(),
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

    #[test]
    fn peer_edits_preserve_duplicate_parameters_and_runtime_case_precedence() {
        let key = "01".repeat(32);
        let other = "02".repeat(32);
        let body = format!(
            "(Public-Key={key},public-key={other},allowed-ips=192.0.2.0/24,Endpoint=old.example.test:51820,Endpoint=wg.example.test:51820,endpoint=ignored.example.test:51820,keepalive=0,keepalive=25)"
        );
        let mut peers = parse_wireguard_editor_peers(&body).unwrap();
        assert_eq!(peers[0].fields["public-key"], key);
        assert_eq!(peers[0].fields["endpoint"], "wg.example.test:51820");
        assert_eq!(peers[0].fields["keepalive"], "25");
        let original = parse_peer(&split_peer_groups(&body).unwrap()[0]).unwrap();
        peers[0].fields.insert("keepalive".into(), "30".into());
        let encoded = serialize_wireguard_editor_peers(&peers).unwrap();
        let reparsed = parse_wireguard_editor_peers(&encoded).unwrap();
        assert_eq!(reparsed[0].parameters.len(), peers[0].parameters.len());
        assert!(encoded.contains("Public-Key="));
        assert!(encoded.contains("public-key="));
        let updated = parse_peer(&split_peer_groups(&encoded).unwrap()[0]).unwrap();
        assert_eq!(updated.public_key, original.public_key);
        assert_eq!(updated.endpoint_host, original.endpoint_host);
        assert_eq!(updated.keepalive, Some(30));
        assert!(encoded.contains("keepalive=0, keepalive=30"));
        peers[0].fields.remove("keepalive");
        let removed = serialize_wireguard_editor_peers(&peers).unwrap();
        assert!(!removed.contains("keepalive="));
    }
}
