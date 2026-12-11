//! Native editor operations use the same parser as live WireGuard policies.

use super::{parse_peer, split_peer_groups};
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
    validate_wireguard_editor_fields(&parsed, name, complete)
}

pub fn validate_wireguard_editor_fields(
    parsed: &profile::Profile,
    name: &str,
    complete: bool,
) -> Result<()> {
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
            "private-key-keystore-name" => {
                !value.trim().is_empty() && !value.contains(['\r', '\n', '\0'])
            }
            "self-ip" => value.trim().parse::<std::net::Ipv4Addr>().is_ok(),
            "self-ip-v6" => value.trim().parse::<std::net::Ipv6Addr>().is_ok(),
            "dns-server" => super::split_quoted_csv(value).is_ok_and(|values| {
                values
                    .iter()
                    .all(|value| super::parse_dns_server(value).is_ok())
            }),
            "prefer-ipv6" => super::parse_bool(value, "prefer-ipv6").is_ok(),
            "allow-peer-access" | "accept-incoming" => {
                super::parse_bool(value, "allow-peer-access").is_ok()
            }
            "listen-port" => super::parse_listen_port(value).is_ok(),
            "peer-passthrough-ports" => super::PassthroughPorts::parse(value).is_ok(),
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
        // Sources may keep [Keystore] in another document. The expanded
        // profile resolves the item; here only its presence is required.
        super::config::config_with_keystore(parsed, name, |_| Ok([1; 32])).map_err(|_| anyhow!(
        "WireGuard requires one private key, a local tunnel address and at least one peer; DNS servers need a matching address family and peer route"
        ))?;
    }
    Ok(())
}

fn validate_wireguard_module_fragment(source: &str, name: &str) -> Result<()> {
    ensure!(
        !profile::wireguard_editor_blocks(source, name, true)
            .map_err(anyhow::Error::msg)?
            .is_empty(),
        "Missing WireGuard section"
    );
    let mut module = profile::parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Invalid WireGuard module syntax"))?;
    // Physical fields are checked here; the bound candidate expands includes
    // and validates operations against the actual base declarations.
    for section in &mut module.sections {
        section
            .entries
            .retain(|entry| !matches!(entry, Entry::Include { .. }));
    }
    let mut base = module.clone();
    base.sections
        .retain(|section| section.name == "WireGuard" && section.arg.as_deref() == Some(name));
    base.sections.truncate(1);
    for section in &mut base.sections {
        section.entries.clear();
    }
    base.include_requirements.clear();
    let merged = profile::apply_module_layer(base, module)
        .map_err(|_| anyhow!("Invalid WireGuard module declarations"))?;
    validate_wireguard_editor_fields(&merged, name, false)
}

fn validate_wireguard_draft_source(
    source: &str,
    name: &str,
    complete: bool,
    module: bool,
) -> Result<()> {
    if module {
        validate_wireguard_module_fragment(source, name)
    } else {
        validate_wireguard_editor_source_impl(source, name, complete)
    }
}

pub fn validate_wireguard_editor_file(path: &std::path::Path, name: &str) -> Result<()> {
    let profile = profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| anyhow!("Invalid WireGuard profile sources"))?;
    validate_wireguard_editor_profile(&profile, name)
}

pub fn validate_wireguard_editor_profile(profile: &profile::Profile, name: &str) -> Result<()> {
    let mut keystore_failed = false;
    super::config::config_with_keystore(profile, name, |item| {
        crate::profile::resolve_wireguard_keystore_private_key(profile, item)
            .map_err(anyhow::Error::msg)
            .inspect_err(|_| keystore_failed = true)
    })
    .map_err(|_| {
        // Name the failing source without echoing the item, which may be a pasted secret.
        if keystore_failed && !crate::profile::keystore_definitions_valid(profile) {
            anyhow!("The WireGuard private key is unavailable: the Keystore section is invalid")
        } else if keystore_failed {
            anyhow!(
                "The WireGuard private key is unavailable: its Keystore item is unnamed, doesn't exist or isn't a WireGuard private key"
            )
        } else {
            anyhow!(
                "WireGuard requires one private key, a local tunnel address and at least one peer; DNS servers need a matching address family and peer route"
            )
        }
    })?;
    Ok(())
}

pub fn update_wireguard_editor_source(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String> {
    update_wireguard_editor_source_impl(source, name, changes, declarations, true, false)
}

pub fn update_wireguard_editor_fragment(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String> {
    update_wireguard_editor_source_impl(source, name, changes, declarations, false, false)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardBlockChange {
    pub header_line: usize,
    pub expected_header_raw: String,
    pub changes: Vec<ProfileValueChange>,
    pub declarations: Vec<ProfileEntryValueChange>,
}

pub fn update_wireguard_editor_draft(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    blocks: &[WireGuardBlockChange],
    fragment: bool,
) -> Result<String> {
    update_wireguard_editor_draft_impl(source, name, changes, declarations, blocks, fragment, false)
}

pub fn update_wireguard_editor_module_draft(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    blocks: &[WireGuardBlockChange],
) -> Result<String> {
    update_wireguard_editor_draft_impl(source, name, changes, declarations, blocks, true, true)
}

fn update_wireguard_editor_draft_impl(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    blocks: &[WireGuardBlockChange],
    fragment: bool,
    module: bool,
) -> Result<String> {
    ensure!(
        blocks.is_empty() || (changes.is_empty() && declarations.is_empty()),
        "WireGuard block and whole-section edits cannot be mixed"
    );
    if !blocks.is_empty()
        || (changes.is_empty()
            && declarations.is_empty()
            && profile::wireguard_editor_blocks(source, name, fragment)
                .map_err(anyhow::Error::msg)?
                .len()
                > 1)
    {
        update_wireguard_editor_blocks_impl(source, name, blocks, fragment, module)
    } else {
        update_wireguard_editor_source_impl(source, name, changes, declarations, !fragment, module)
    }
}

/// Preconditions and declaration lines refer to isolated original blocks. Apply
/// replacements backwards so insertions cannot relocate another block's draft.
pub fn update_wireguard_editor_blocks(
    source: &str,
    name: &str,
    changes: &[WireGuardBlockChange],
    fragment: bool,
) -> Result<String> {
    update_wireguard_editor_blocks_impl(source, name, changes, fragment, false)
}

fn update_wireguard_editor_blocks_impl(
    source: &str,
    name: &str,
    changes: &[WireGuardBlockChange],
    fragment: bool,
    module: bool,
) -> Result<String> {
    ensure!(changes.len() <= 128, "Too many WireGuard block edits");
    let blocks =
        profile::wireguard_editor_blocks(source, name, fragment).map_err(|error| anyhow!(error))?;
    let mut edited = std::collections::BTreeSet::new();
    let mut replacements = Vec::new();
    for change in changes {
        ensure!(
            edited.insert(change.header_line),
            "WireGuard block may only be edited once"
        );
        let block = blocks
            .iter()
            .find(|block| {
                block.header_line == change.header_line
                    && block.header_raw == change.expected_header_raw
            })
            .ok_or_else(|| anyhow!("WireGuard block changed; reopen the editor"))?;
        let updated = update_wireguard_editor_source_impl(
            &block.source,
            name,
            &change.changes,
            &change.declarations,
            false,
            module,
        )?;
        replacements.push((block.start, block.end, updated));
    }
    replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.0));
    let final_bytes = replacements
        .iter()
        .try_fold(source.len(), |length, (start, end, replacement)| {
            length
                .checked_sub(end - start)?
                .checked_add(replacement.len())
        })
        .ok_or_else(|| anyhow!("WireGuard draft size overflow"))?;
    ensure!(
        final_bytes <= 8 * 1024 * 1024,
        "WireGuard draft exceeds the size limit"
    );
    let mut updated = source.to_string();
    for (start, end, replacement) in replacements {
        updated.replace_range(start..end, &replacement);
    }
    profile::validate_profile_source_edit(source, &updated).map_err(anyhow::Error::msg)?;
    ensure!(
        updated.len() <= 8 * 1024 * 1024,
        "WireGuard draft exceeds the size limit"
    );
    // The runtime intentionally uses the first matching block. Later blocks are
    // preserved independently, not flattened into that active configuration.
    let after = profile::wireguard_editor_blocks(&updated, name, fragment)
        .map_err(|error| anyhow!(error))?;
    if module {
        validate_wireguard_module_fragment(&updated, name)?;
    } else if let Some(first) = after.first() {
        validate_wireguard_editor_source_impl(&first.source, name, !fragment)?;
    } else {
        return Err(anyhow!("Missing WireGuard section"));
    }
    Ok(updated)
}

fn update_wireguard_editor_source_impl(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    complete: bool,
    module: bool,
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
    validate_wireguard_draft_source(&updated, name, complete, module)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::super::config_from_profile;
    use super::*;

    #[test]
    fn module_block_edits_preserve_operations_without_relaxing_ordinary_fields() {
        let source = "[WireGuard shared]\nmtu = 1280\ndns-server = %APPEND% 192.0.2.1 #!MACOS-ONLY\n[WireGuard shared] # keep\ndns-server = %INSERT% 192.0.2.2\n";
        let blocks = profile::wireguard_editor_blocks(source, "shared", true).unwrap();
        let changes = [WireGuardBlockChange {
            header_line: blocks[0].header_line,
            expected_header_raw: blocks[0].header_raw.clone(),
            changes: vec![ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("1400".into()),
            }],
            declarations: vec![],
        }];
        let updated =
            update_wireguard_editor_module_draft(source, "shared", &[], &[], &changes).unwrap();
        assert_eq!(updated, source.replace("1280", "1400"));
        assert!(update_wireguard_editor_draft(source, "shared", &[], &[], &changes, true).is_err());
        let stale = [WireGuardBlockChange {
            header_line: blocks[0].header_line,
            expected_header_raw: "[WireGuard changed]".into(),
            changes: vec![],
            declarations: vec![],
        }];
        assert!(update_wireguard_editor_module_draft(source, "shared", &[], &[], &stale).is_err());
        let invalid = [WireGuardBlockChange {
            header_line: blocks[0].header_line,
            expected_header_raw: blocks[0].header_raw.clone(),
            changes: vec![ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("mock-secret".into()),
            }],
            declarations: vec![],
        }];
        assert!(
            update_wireguard_editor_module_draft(source, "shared", &[], &[], &invalid)
                .is_err_and(|error| !error.to_string().contains("mock-secret"))
        );
    }

    #[test]
    fn peer_access_accepts_only_boolean_values() {
        let source = "[WireGuard shared]\nmtu = 1280\naccept-incoming = true\n";
        let blocks = profile::wireguard_editor_blocks(source, "shared", true).unwrap();
        let change = |key: &str, expected: &str, value: &str| {
            [WireGuardBlockChange {
                header_line: blocks[0].header_line,
                expected_header_raw: blocks[0].header_raw.clone(),
                changes: vec![ProfileValueChange {
                    key: key.into(),
                    expected_value: expected.into(),
                    value: Some(value.into()),
                }],
                declarations: vec![],
            }]
        };
        // The legacy name stays valid in sources edited for another field.
        let updated = update_wireguard_editor_module_draft(
            source,
            "shared",
            &[],
            &[],
            &change("mtu", "1280", "1400"),
        )
        .unwrap();
        assert!(updated.contains("accept-incoming = true"));
        let updated = update_wireguard_editor_module_draft(
            source,
            "shared",
            &[],
            &[],
            &change("allow-peer-access", "", "true"),
        )
        .unwrap();
        assert!(updated.contains("allow-peer-access = true"));
        assert!(
            update_wireguard_editor_module_draft(
                source,
                "shared",
                &[],
                &[],
                &change("allow-peer-access", "", "mock-secret"),
            )
            .is_err_and(|error| !error.to_string().contains("mock-secret"))
        );
    }

    #[test]
    fn listen_port_accepts_ports_and_endpointless_peers() {
        let source = "[WireGuard shared]\nmtu = 1280\n";
        let blocks = profile::wireguard_editor_blocks(source, "shared", true).unwrap();
        let change = |value: &str| {
            [WireGuardBlockChange {
                header_line: blocks[0].header_line,
                expected_header_raw: blocks[0].header_raw.clone(),
                changes: vec![ProfileValueChange {
                    key: "listen-port".into(),
                    expected_value: String::new(),
                    value: Some(value.into()),
                }],
                declarations: vec![],
            }]
        };
        let updated =
            update_wireguard_editor_module_draft(source, "shared", &[], &[], &change("51820"))
                .unwrap();
        assert!(updated.contains("listen-port = 51820"));
        for invalid in ["65536", "-1", "mock-secret"] {
            assert!(
                update_wireguard_editor_module_draft(source, "shared", &[], &[], &change(invalid))
                    .is_err_and(|error| !error.to_string().contains("mock-secret"))
            );
        }
        let peers = parse_wireguard_editor_peers(&format!(
            "(public-key={}, allowed-ips=192.0.2.0/24)",
            "01".repeat(32)
        ))
        .unwrap();
        assert!(!peers[0].fields.contains_key("endpoint"));
    }

    #[test]
    fn passthrough_ports_accept_port_lists_only() {
        let source = "[WireGuard shared]\nmtu = 1280\n";
        let blocks = profile::wireguard_editor_blocks(source, "shared", true).unwrap();
        let change = |value: &str| {
            [WireGuardBlockChange {
                header_line: blocks[0].header_line,
                expected_header_raw: blocks[0].header_raw.clone(),
                changes: vec![ProfileValueChange {
                    key: "peer-passthrough-ports".into(),
                    expected_value: String::new(),
                    value: Some(value.into()),
                }],
                declarations: vec![],
            }]
        };
        let updated = update_wireguard_editor_module_draft(
            source,
            "shared",
            &[],
            &[],
            &change("22, 8000-8003"),
        )
        .unwrap();
        assert!(updated.contains("peer-passthrough-ports = 22, 8000-8003"));
        for invalid in ["0", "8003-8000", "22,,23", "mock-secret"] {
            assert!(
                update_wireguard_editor_module_draft(source, "shared", &[], &[], &change(invalid))
                    .is_err_and(|error| !error.to_string().contains("mock-secret")),
                "{invalid}"
            );
        }
    }

    #[test]
    fn block_edits_keep_headers_preconditions_and_first_block_runtime_semantics() {
        let key = "01".repeat(32);
        let source = format!(
            "# keep\r\n[WireGuard shared] # first\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\nmtu = 1280 # original\r\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\r\n[General]\r\nloglevel = info\r\n[WireGuard shared] # second\r\nmtu = 1400 //!REQUIREMENT mock\r\n[WireGuard shared] # preserved\r\nunknown ="
        );
        let blocks = profile::wireguard_editor_blocks(&source, "shared", false).unwrap();
        assert_eq!(blocks.len(), 3);
        let first = WireGuardBlockChange {
            header_line: blocks[0].header_line,
            expected_header_raw: blocks[0].header_raw.clone(),
            changes: vec![
                ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: None,
                },
                ProfileValueChange {
                    key: "dns-server".into(),
                    expected_value: "".into(),
                    value: Some("192.0.2.53".into()),
                },
            ],
            declarations: vec![],
        };
        let second = WireGuardBlockChange {
            header_line: blocks[1].header_line,
            expected_header_raw: blocks[1].header_raw.clone(),
            changes: vec![],
            declarations: vec![ProfileEntryValueChange {
                line: 2,
                expected_raw_line: "mtu = 1400 //!REQUIREMENT mock\r\n".into(),
                value: "1420".into(),
            }],
        };
        let updated =
            update_wireguard_editor_blocks(&source, "shared", &[first, second], false).unwrap();
        let after = profile::wireguard_editor_blocks(&updated, "shared", false).unwrap();
        assert_eq!(after.len(), 3);
        assert_eq!(after[1].source, blocks[1].source.replace("1400", "1420"));
        assert_eq!(after[2].source, blocks[2].source);
        assert!(updated.contains("[General]\r\nloglevel = info\r\n"));
        let parsed = profile::parse_str(&updated, &ParseOptions::default()).unwrap();
        let runtime = config_from_profile(&parsed, "shared").unwrap();
        assert_ne!(runtime.mtu, 1420);
        assert_eq!(
            update_wireguard_editor_blocks(&source, "shared", &[], false).unwrap(),
            source
        );
    }

    #[test]
    fn block_edits_reject_changed_headers_duplicate_targets_and_foreign_declarations() {
        let source =
            "[WireGuard shared] # first\nmtu = 1280\n[WireGuard shared] # second\nmtu = 1400\n";
        let make = || WireGuardBlockChange {
            header_line: 1,
            expected_header_raw: "[WireGuard shared] # first".into(),
            changes: vec![],
            declarations: vec![ProfileEntryValueChange {
                line: 4,
                expected_raw_line: "mtu = 1400\n".into(),
                value: "1420".into(),
            }],
        };
        assert!(update_wireguard_editor_blocks(source, "shared", &[make()], true).is_err());
        let mut changed = make();
        changed.expected_header_raw = "[WireGuard shared] # replaced".into();
        changed.declarations.clear();
        assert!(update_wireguard_editor_blocks(source, "shared", &[changed], true).is_err());
        let mut first = make();
        first.declarations.clear();
        let mut duplicate = make();
        duplicate.declarations.clear();
        assert!(
            update_wireguard_editor_blocks(source, "shared", &[first, duplicate], true).is_err()
        );
        assert!(update_wireguard_editor_blocks(source, "other", &[make()], true).is_err());
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}");
        let mut change = make();
        change.header_line = 2;
        change.declarations.clear();
        change.changes.push(ProfileValueChange {
            key: "mtu".into(),
            expected_value: "1280".into(),
            value: Some("1300".into()),
        });
        assert!(
            update_wireguard_editor_blocks(&managed, "shared", &[change], true)
                .unwrap_err()
                .to_string()
                .contains("read-only")
        );
    }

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
        // Loading ignores `system`, but the editor does not write it.
        for value in ["system", "192.0.2.53, system"] {
            let invalid = update_wireguard_editor_source(
                &source,
                "test",
                &[ProfileValueChange {
                    key: "dns-server".into(),
                    expected_value: "".into(),
                    value: Some(value.into()),
                }],
                &[],
            );
            assert!(invalid.is_err(), "{value}");
        }
    }

    #[test]
    fn keystore_named_private_keys_validate_sources_and_expanded_profiles() {
        let key = "01".repeat(32);
        let named = source().replacen(
            &format!("private-key = {key}"),
            "private-key-keystore-name = mock-secret",
            1,
        );
        // The item may live in another document; a complete source names it.
        validate_wireguard_editor_source(&named, "test").unwrap();
        for invalid in [
            named.replacen(
                "private-key-keystore-name = mock-secret",
                &format!("private-key-keystore-name = mock-secret\r\nprivate-key = {key}"),
                1,
            ),
            named.replacen("= mock-secret", "= ", 1),
        ] {
            let error = validate_wireguard_editor_source(&invalid, "test")
                .unwrap_err()
                .to_string();
            assert!(!error.contains("mock-secret"), "{error}");
        }

        let profile = |keystore: &str| {
            profile::parse_str(
                &format!("{named}\r\n[Keystore]\r\n{keystore}"),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        validate_wireguard_editor_profile(
            &profile(&format!(
                "MOCK-SECRET = type=wireguard-private-key, base64={key}\r\n"
            )),
            "test",
        )
        .unwrap();
        for keystore in [
            String::new(),
            "mock-secret = type=openssh-private-key, base64=bW9jaw==\r\n".into(),
        ] {
            let error = validate_wireguard_editor_profile(&profile(&keystore), "test")
                .unwrap_err()
                .to_string();
            assert!(error.contains("Keystore item"), "{error}");
            assert!(!error.contains("mock-secret"), "{error}");
        }
        // An unrelated invalid item is reported as such.
        let error = validate_wireguard_editor_profile(
            &profile(&format!(
                "mock-secret = type=wireguard-private-key, base64={key}\r\nmock-other = type=wireguard-private-key, base64=bW9jaw==\r\n"
            )),
            "test",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("Keystore section is invalid"), "{error}");
        assert!(!error.contains("mock-secret"), "{error}");
        // An empty name is a Keystore problem too.
        let error = validate_wireguard_editor_profile(
            &profile::parse_str(
                &format!(
                    "{}\r\n[Keystore]\r\nmock-secret = type=wireguard-private-key, base64={key}\r\n",
                    named.replacen("= mock-secret", "= ", 1)
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap(),
            "test",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("Keystore item is unnamed"), "{error}");
        // So is an invalid section that also lacks the named item.
        let error = validate_wireguard_editor_profile(
            &profile("mock-other = type=wireguard-private-key, base64=bW9jaw==\r\n"),
            "test",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("Keystore section is invalid"), "{error}");
        assert!(!error.contains("mock-secret"), "{error}");
        // A key pasted into the name field is not echoed.
        let pasted = "ab".repeat(32);
        let error = validate_wireguard_editor_profile(
            &profile::parse_str(
                &format!(
                    "{}\r\n[Keystore]\r\nmock-secret = type=wireguard-private-key, base64={key}\r\n",
                    named.replacen("= mock-secret", &format!("= {pasted}"), 1)
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap(),
            "test",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("Keystore item"), "{error}");
        assert!(!error.contains(&pasted), "{error}");
        // Other section errors keep the general message.
        let without_address = profile::parse_str(
            &format!(
                "{}\r\n[Keystore]\r\nmock-secret = type=wireguard-private-key, base64={key}\r\n",
                named.replacen("self-ip = 192.0.2.2\r\n", "", 1)
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = validate_wireguard_editor_profile(&without_address, "test")
            .unwrap_err()
            .to_string();
        assert!(error.contains("local tunnel address"), "{error}");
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
