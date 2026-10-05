//! Compose node and named-tunnel drafts without writing files. The publisher
//! must bind these snapshots, validate the expanded namespace and roll back
//! the entire batch on failure; fragment validation is not publication approval.

use crate::profile::{
    self, PolicyFileEdit, ProfileEntryValueChange, ProfileValueChange, ProxyDefinition,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProxyDraftMutation {
    Add {
        name: String,
        definition: ProxyDefinition,
    },
    Update {
        line: usize,
        expected_raw_line: String,
        definition: ProxyDefinition,
    },
    Duplicate {
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: ProxyDefinition,
    },
}

impl ProxyDraftMutation {
    pub(super) fn definition(&self) -> &ProxyDefinition {
        match self {
            Self::Add { definition, .. }
            | Self::Update { definition, .. }
            | Self::Duplicate { definition, .. } => definition,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTunnelSourceDraft {
    pub path: PathBuf,
    pub section: String,
    pub name: String,
    pub changes: Vec<ProfileValueChange>,
    pub declarations: Vec<ProfileEntryValueChange>,
    #[serde(default)]
    pub blocks: Vec<super::WireGuardBlockChange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTunnelProxyDraft {
    pub documents: Vec<PolicyFileEdit>,
    pub proxy_path: PathBuf,
    pub mutation: ProxyDraftMutation,
    pub tunnel_sources: Vec<NamedTunnelSourceDraft>,
}

#[derive(Serialize)]
pub struct NamedTunnelProxyEditPlan {
    pub documents: Vec<PolicyFileEdit>,
    pub section: String,
    pub name: String,
}

/// All declaration preconditions refer to the original snapshots. Apply tunnel
/// edits first, then relocate the proxy by its structural ordinal and raw line;
/// tunnel insertions must not invalidate the user's original proxy line number.
pub fn plan_named_tunnel_proxy_edit(
    draft: NamedTunnelProxyDraft,
) -> Result<NamedTunnelProxyEditPlan> {
    plan_named_tunnel_proxy_edit_with_seed(draft, None)
}

pub(super) fn plan_named_tunnel_proxy_edit_with_seed(
    mut draft: NamedTunnelProxyDraft,
    seed: Option<PolicyFileEdit>,
) -> Result<NamedTunnelProxyEditPlan> {
    ensure!(
        draft.documents.len() <= 128,
        "Too many configuration sources"
    );
    let mut paths = BTreeSet::new();
    let mut bytes = 0usize;
    for document in &draft.documents {
        ensure!(
            document.path.is_absolute() && paths.insert(document.path.clone()),
            "Configuration source paths must be unique and absolute"
        );
        ensure!(
            document.original == document.source,
            "Draft source must match its original snapshot"
        );
        bytes = bytes.saturating_add(document.original.len());
        ensure!(
            document.original.len() <= 8 * 1024 * 1024 && bytes <= 32 * 1024 * 1024,
            "Configuration draft exceeds the size limit"
        );
    }
    let definition = draft.mutation.definition();
    let section = match definition.protocol.to_ascii_lowercase().as_str() {
        "wireguard" => "WireGuard",
        "tailscale" => "Tailscale",
        _ => return Err(anyhow!("Node does not reference a named tunnel")),
    };
    let name = profile::proxy_editor_presentation(definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    if section == "WireGuard" {
        profile::wireguard_profile_entries("", &name)
            .map_err(|_| anyhow!("Invalid named tunnel reference"))?;
    } else {
        profile::tailscale_profile_entries("", &name)
            .map_err(|_| anyhow!("Invalid named tunnel reference"))?;
    }
    let proxy_index = draft
        .documents
        .iter()
        .position(|document| document.path == draft.proxy_path)
        .ok_or_else(|| anyhow!("Node source is missing from the draft"))?;
    let original_entries = profile::proxy_profile_entries(&draft.documents[proxy_index].original)
        .map_err(|_| anyhow!("Invalid node source"))?;
    let ordinal = match &draft.mutation {
        ProxyDraftMutation::Add { .. } => None,
        ProxyDraftMutation::Update {
            line,
            expected_raw_line,
            ..
        }
        | ProxyDraftMutation::Duplicate {
            line,
            expected_raw_line,
            ..
        } => Some(
            original_entries
                .iter()
                .position(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                .ok_or_else(|| anyhow!("Node declaration changed; reopen the editor"))?,
        ),
    };
    let extends_final_proxy_line = seed
        .as_ref()
        .is_some_and(|seed| seed.path == draft.proxy_path && !seed.original.ends_with('\n'));
    if let Some(seed) = seed {
        ensure!(
            section == "WireGuard",
            "Only WireGuard copy seeds are supported"
        );
        ensure!(
            matches!(draft.mutation, ProxyDraftMutation::Duplicate { .. }),
            "A copy seed requires a duplicated node"
        );
        let target = draft
            .documents
            .iter_mut()
            .find(|document| document.path == seed.path)
            .ok_or_else(|| anyhow!("Copy destination is missing from the draft"))?;
        ensure!(
            target.original == seed.original && seed.source.starts_with(&seed.original),
            "Copy destination precondition does not match its source"
        );
        ensure!(
            seed.source.len() <= 8 * 1024 * 1024,
            "Copy destination exceeds the size limit"
        );
        target.source = seed.source;
    }
    let mut edited_paths = BTreeSet::new();
    for tunnel in draft.tunnel_sources {
        ensure!(
            tunnel.section == section && tunnel.name == name,
            "Tunnel draft no longer matches the node reference"
        );
        ensure!(
            edited_paths.insert(tunnel.path.clone()),
            "A tunnel source may only be edited once per draft"
        );
        let document = draft
            .documents
            .iter_mut()
            .find(|document| document.path == tunnel.path)
            .ok_or_else(|| anyhow!("Tunnel source is missing from the draft"))?;
        document.source = if section == "WireGuard" {
            super::update_wireguard_editor_draft(
                &document.source,
                &name,
                &tunnel.changes,
                &tunnel.declarations,
                &tunnel.blocks,
                true,
            )?
        } else {
            ensure!(tunnel.blocks.is_empty(), "Block edits require WireGuard");
            super::update_tailscale_editor_source(
                &document.source,
                &name,
                &tunnel.changes,
                &tunnel.declarations,
                true,
            )?
        };
    }
    let proxy_document = &mut draft.documents[proxy_index];
    let relocated = if let Some(ordinal) = ordinal {
        let entries = profile::proxy_profile_entries(&proxy_document.source)
            .map_err(|_| anyhow!("Invalid edited node source"))?;
        ensure!(
            entries.len() == original_entries.len(),
            "Tunnel edit changed node declarations"
        );
        let entry = entries
            .into_iter()
            .nth(ordinal)
            .ok_or_else(|| anyhow!("Node declaration is missing"))?;
        ensure!(
            entry.raw_line == original_entries[ordinal].raw_line
                || (extends_final_proxy_line
                    && !original_entries[ordinal].raw_line.ends_with('\n')
                    && entry.raw_line.trim_end_matches(['\r', '\n'])
                        == original_entries[ordinal].raw_line),
            "Tunnel edit changed the node declaration"
        );
        Some(entry)
    } else {
        None
    };
    proxy_document.source = match draft.mutation {
        ProxyDraftMutation::Add { name, definition } => {
            profile::add_proxy_profile_entry(&proxy_document.source, &name, &definition)
        }
        ProxyDraftMutation::Update { definition, .. } => {
            let entry = relocated.ok_or_else(|| anyhow!("Node declaration is missing"))?;
            profile::update_proxy_profile_entry(
                &proxy_document.source,
                entry.line,
                &entry.raw_line,
                &definition,
            )
        }
        ProxyDraftMutation::Duplicate {
            name, definition, ..
        } => {
            let entry = relocated.ok_or_else(|| anyhow!("Node declaration is missing"))?;
            profile::duplicate_proxy_profile_entry(
                &proxy_document.source,
                entry.line,
                &entry.raw_line,
                &name,
                &definition,
            )
        }
    }
    .map_err(|_| anyhow!("Invalid or stale node draft"))?;
    Ok(NamedTunnelProxyEditPlan {
        documents: draft.documents,
        section: section.into(),
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(path: &str, original: &str) -> PolicyFileEdit {
        PolicyFileEdit {
            path: path.into(),
            original: original.into(),
            source: original.into(),
        }
    }

    fn change(key: &str, expected: &str, value: &str) -> ProfileValueChange {
        ProfileValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: Some(value.into()),
        }
    }

    #[test]
    fn relocates_node_after_tunnel_insertion_and_preserves_raw_annotations() {
        let original = "# keep\r\n[Tailscale test]\r\nauth-key = mock-secret\r\n[Proxy]\r\nExample = Tailscale, section-name=test //!REQUIREMENT mock\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let entry = profile::proxy_profile_entries(original).unwrap().remove(0);
        let mut definition = entry.definition.unwrap();
        definition
            .parameters
            .push(("test-timeout".into(), "3".into()));
        let plan = plan_named_tunnel_proxy_edit(NamedTunnelProxyDraft {
            documents: vec![document("/mock/Example.conf", original)],
            proxy_path: "/mock/Example.conf".into(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: "/mock/Example.conf".into(),
                section: "Tailscale".into(),
                name: "test".into(),
                changes: vec![change("mtu", "", "1300")],
                declarations: vec![],
            }],
        })
        .unwrap();
        assert_eq!(plan.name, "test");
        assert_eq!(plan.documents[0].original, original);
        let source = &plan.documents[0].source;
        assert!(source.contains("mtu = 1300\r\n"));
        assert!(source.contains("test-timeout=3 //!REQUIREMENT mock\r\n"));
        assert!(source.ends_with("[Rule]\r\nFINAL,DIRECT\r\n"));
    }

    #[test]
    fn combines_separate_sources_and_retains_unedited_dependencies() {
        let original = "[Proxy]\nExample = WireGuard, section-name=test\n";
        let entry = profile::proxy_profile_entries(original).unwrap().remove(0);
        let plan = plan_named_tunnel_proxy_edit(NamedTunnelProxyDraft {
            documents: vec![
                document("/mock/root.conf", "[Proxy]\n#!include proxy.conf\n"),
                document("/mock/proxy.conf", original),
                document("/mock/tunnel.conf", "[WireGuard test]\nmtu = 1280\n"),
            ],
            proxy_path: "/mock/proxy.conf".into(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition: entry.definition.unwrap(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: "/mock/tunnel.conf".into(),
                section: "WireGuard".into(),
                name: "test".into(),
                changes: vec![change("mtu", "1280", "1300")],
                declarations: vec![],
            }],
        })
        .unwrap();
        assert_eq!(plan.documents[0].original, plan.documents[0].source);
        assert!(
            plan.documents[1]
                .source
                .contains("Copy = WireGuard, section-name=test")
        );
        assert_eq!(plan.documents[2].source, "[WireGuard test]\nmtu = 1300\n");
    }

    #[test]
    fn effective_reference_and_preconditions_reject_mismatched_drafts() {
        let definition =
            profile::parse_proxy_definition("tailscale, section-name=wrong, SECTION-NAME=test")
                .unwrap();
        let build = || NamedTunnelProxyDraft {
            documents: vec![document(
                "/mock/root.conf",
                "[Tailscale test]\nauth-key = mock-secret\n",
            )],
            proxy_path: "/mock/root.conf".into(),
            mutation: ProxyDraftMutation::Add {
                name: "Example".into(),
                definition: definition.clone(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: "/mock/root.conf".into(),
                section: "Tailscale".into(),
                name: "test".into(),
                changes: vec![change("mtu", "", "1300")],
                declarations: vec![],
            }],
        };
        assert_eq!(plan_named_tunnel_proxy_edit(build()).unwrap().name, "test");
        let mut draft = build();
        draft.tunnel_sources[0].name = "other".into();
        assert!(plan_named_tunnel_proxy_edit(draft).is_err());
        let mut draft = build();
        draft.tunnel_sources[0].section = "WireGuard".into();
        assert!(plan_named_tunnel_proxy_edit(draft).is_err());
        let mut draft = build();
        draft.documents[0].source.push_str("# changed\n");
        assert!(plan_named_tunnel_proxy_edit(draft).is_err());
        let mut draft = build();
        draft.tunnel_sources[0].changes[0].expected_value = "stale".into();
        assert!(plan_named_tunnel_proxy_edit(draft).is_err());
        let mut draft = build();
        draft.documents.push(document("/mock/root.conf", ""));
        assert!(plan_named_tunnel_proxy_edit(draft).is_err());
    }

    #[test]
    fn declaration_edits_keep_duplicates_and_conditions_before_node_relocation() {
        let original = "[Tailscale test]\nauth-key = mock-secret\nmtu = 1280 //!REQUIREMENT first\nmtu = 1300 //!REQUIREMENT second\n[Proxy]\nExample = tailscale, section-name=test, custom=one, custom=two\n";
        let entry = profile::proxy_profile_entries(original).unwrap().remove(0);
        let declaration = profile::tailscale_profile_entries(original, "test")
            .unwrap()
            .into_iter()
            .find(|entry| entry.value == "1280")
            .unwrap();
        let plan = plan_named_tunnel_proxy_edit(NamedTunnelProxyDraft {
            documents: vec![document("/mock/root.conf", original)],
            proxy_path: "/mock/root.conf".into(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                definition: entry.definition.unwrap(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: "/mock/root.conf".into(),
                section: "Tailscale".into(),
                name: "test".into(),
                changes: vec![],
                declarations: vec![ProfileEntryValueChange {
                    line: declaration.line,
                    expected_raw_line: declaration.raw_line,
                    value: "1320".into(),
                }],
            }],
        })
        .unwrap();
        assert_eq!(
            plan.documents[0].source,
            original.replacen("1280", "1320", 1)
        );
        assert!(plan.documents[0].source.contains(&entry.raw_line));
    }
}
