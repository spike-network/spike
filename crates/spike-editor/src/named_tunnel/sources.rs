//! Bind local node/tunnel drafts to physical sources and file identities.
//! Cached and running namespaces require a separate complete-source binding.

pub use crate::file::named_tunnel_sources::*;
pub use crate::section::preview::{CopiedNamedTunnelProxyDraft, prepare_copied_named_tunnel_proxy};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::path::Path;

#[doc(hidden)]
#[derive(Serialize)]
/// Copy seeds are reconstructed from bound sources, never supplied by a client.
pub struct EditorNamedTunnelDraft {
    pub draft: BoundNamedTunnelProxyDraft,
    pub original_name: Option<String>,
    #[serde(skip)]
    pub copy_graph:
        Option<std::sync::Arc<crate::unlink::transaction::CachedNamedTunnelCopyGraphSources>>,
}

pub(crate) async fn named_tunnel_draft_namespace(
    sources: &crate::section::preview::EditorTestSources,
    definition: &crate::profile::ProxyDefinition,
    dependency: EditorNamedTunnelDraft,
    keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
) -> Result<crate::runtime::provider::remote_include::ProfileWithDocuments> {
    ensure!(
        serde_json::to_vec(&dependency)?.len() <= 4 * 1024 * 1024,
        "Editor dependency draft exceeds 4 MiB"
    );
    let mut draft = dependency.draft;
    ensure!(
        draft.profile_path.canonicalize()? == sources.path().canonicalize()?
            && serde_json::to_value(draft.mutation.definition())?
                == serde_json::to_value(definition)?,
        "Editor dependency draft does not match the test source"
    );
    draft.installed_dir = sources.installed_dir().map(Path::to_path_buf);
    // Shared-reference acknowledgement protects publication. A private
    // candidate cannot modify any of those sources or active decisions.
    draft.acknowledge_shared_references = true;
    sources.verify().await?;
    if let Some(graph) = dependency.copy_graph {
        ensure!(
            dependency.original_name.is_none(),
            "Editor copy draft has ambiguous origins"
        );
        let namespace = graph
            .editor_draft_namespace(sources.path(), sources.binding(), draft, keystore)
            .await?;
        sources.verify().await?;
        return Ok(namespace);
    }
    sources
        .named_tunnel_inline_draft_namespace(draft, dependency.original_name, keystore)
        .await
}

pub(crate) async fn validate_tailscale_authorization_source(
    sources: &crate::section::preview::EditorTestSources,
    selected: &Path,
    definition: &crate::profile::ProxyDefinition,
    candidate: &crate::profile::Profile,
    copy_graph: Option<&crate::unlink::transaction::CachedNamedTunnelCopyGraphSources>,
) -> Result<()> {
    let name = sources
        .validate_tailscale_authorization_selected_source(selected, definition)
        .await?;
    if let Some(graph) = copy_graph {
        graph
            .verify_authorization_sources(sources.path(), sources.binding(), &name, candidate)
            .await?;
        return sources.verify().await;
    }
    sources
        .validate_tailscale_authorization_inline_source(&name, candidate)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::management::fingerprint;
    use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::profile::{self, ProfileValueChange, ProxyDefinition};
    use std::path::PathBuf;

    #[test]
    fn wildcard_named_tunnel_edit_targets_the_defining_file() {
        let fixture = Fixture::new();
        let root_text = "[Proxy]\nLocal = tailscale,section-name=shared\n[Tailscale *]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n";
        let root = fixture.write("Root.conf", root_text);
        let tunnel_text = "[Tailscale shared]\ninteractive-login=true\nmtu=1280\n[Tailscale Other]\ninteractive-login=true\nmtu=1400\n[General]\nloglevel=info\n";
        let tunnel = fixture.write("Tunnel.dconf", tunnel_text);
        let entry = profile::proxy_profile_entries(root_text).unwrap().remove(0);
        let definition = entry.definition.unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &root, &definition, None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(snapshot.shared_nodes.len(), 1);
        assert_eq!(snapshot.tunnel_sources.len(), 2);
        assert_eq!(snapshot.tunnel_sources[0].local_declarations, 0);
        assert_eq!(snapshot.tunnel_sources[1].path, tunnel);
        assert!(!snapshot.tunnel_sources[1].read_only);
        let plan = plan_bound_named_tunnel_proxy_edit(BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: tunnel.clone(),
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1320".into()),
                }],
                declarations: vec![],
                blocks: vec![],
            }],
            acknowledge_shared_references: false,
        })
        .unwrap();
        let changed = plan
            .documents
            .iter()
            .find(|doc| doc.path == tunnel)
            .unwrap();
        assert_eq!(
            changed.source,
            tunnel_text.replacen("mtu=1280", "mtu=1320", 1)
        );
        assert_eq!(
            plan.documents
                .iter()
                .find(|doc| doc.path == root)
                .unwrap()
                .source,
            root_text
        );
        let candidate = profile::parse_file_with_local_sources(
            &root,
            &profile::ParseOptions::default(),
            plan.documents
                .iter()
                .map(|doc| (doc.path.clone(), doc.source.clone()))
                .collect(),
        )
        .unwrap();
        assert_eq!(
            profile::profile_named_section_names(&candidate, "Tailscale").unwrap(),
            ["shared", "Other"]
        );
        assert_eq!(std::fs::read_to_string(root).unwrap(), root_text);
        assert_eq!(std::fs::read_to_string(tunnel).unwrap(), tunnel_text);
    }

    #[tokio::test]
    async fn tailscale_copy_binds_local_sources_and_keeps_login_state_out_of_the_plan() {
        let fixture = Fixture::new();
        let source = "[Proxy]\r\nOriginal = tailscale,section-name=shared\r\n[Tailscale shared]\r\ninteractive-login = true\r\n#!include Tunnel.dconf\r\n";
        let root = fixture.write("Example.conf", source);
        let detached = "[Tailscale shared]\r\ncontrol-url = https://control.example.test/ # keep\r\nmtu = 1280 #!MACOS-ONLY\r\n";
        let child = fixture.write("Tunnel.dconf", detached);
        let state = fixture.write("identity.state", "mock-secret");
        let definition = profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            definition,
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        assert_eq!(snapshot.section, "Tailscale");
        assert_ne!(snapshot.name, "shared");
        assert!(!prepared.source[source.len()..].contains("#!include"));
        assert!(prepared.source[source.len()..].contains("#!MACOS-ONLY"));
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        let candidate = &plan
            .documents
            .iter()
            .find(|doc| doc.path == root)
            .unwrap()
            .source;
        assert!(candidate.contains("Independent = tailscale"));
        assert_eq!(
            profile::tailscale_profile_entries(candidate, &snapshot.name)
                .unwrap()
                .len(),
            3
        );
        assert!(plan.documents.iter().all(|doc| doc.path != state));
        assert!(
            plan.documents
                .iter()
                .filter(|doc| doc.path != root)
                .all(|doc| doc.source == doc.original)
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), detached);
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "mock-secret");
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let fields = profile::tailscale_profile_entries(&prepared.source, &snapshot.name).unwrap();
        let mtu = fields.iter().find(|field| field.key == "mtu").unwrap();
        let edited = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(
                snapshot,
                &prepared.draft.definition,
                vec![NamedTunnelSourceDraft {
                    path: root.clone(),
                    section: "Tailscale".into(),
                    name: snapshot.name.clone(),
                    changes: vec![],
                    declarations: vec![profile::ProfileEntryValueChange {
                        line: mtu.line,
                        expected_raw_line: mtu.raw_line.clone(),
                        value: "1300".into(),
                    }],
                    blocks: vec![],
                }],
            ),
            "shared",
        )
        .unwrap();
        assert!(
            edited
                .documents
                .iter()
                .find(|doc| doc.path == root)
                .unwrap()
                .source
                .contains("mtu = 1300 #!MACOS-ONLY")
        );
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "other",
            )
            .is_err()
        );
        std::fs::write(&child, detached.replace("1280", "1300")).unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared",
            )
            .is_err()
        );
    }

    fn independent_copy_request(
        snapshot: &NamedTunnelProxySources,
        definition: &ProxyDefinition,
        tunnel_sources: Vec<NamedTunnelSourceDraft>,
    ) -> BoundNamedTunnelProxyDraft {
        let source = snapshot
            .documents
            .iter()
            .find(|document| document.path == snapshot.proxy_path)
            .unwrap();
        let entry = profile::proxy_profile_entries(&source.original)
            .unwrap()
            .remove(0);
        BoundNamedTunnelProxyDraft {
            profile_path: snapshot.profile_path.clone(),
            proxy_path: snapshot.proxy_path.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Independent".into(),
                definition: definition.clone(),
            },
            tunnel_sources,
            acknowledge_shared_references: false,
        }
    }

    #[tokio::test]
    async fn independent_copy_publishes_node_and_unchanged_fields_and_recovers_rollback() {
        let fixture = Fixture::new();
        let root_source = "# keep root\r\n[WireGuard shared]\r\n#!include Tunnel.dconf\r\n[Proxy]\r\n#!include Nodes.dconf\r\n[Rule]\r\nFINAL,DIRECT";
        let root = fixture.write("Example.conf", root_source);
        let nodes_source = "[Proxy]\r\nOriginal = WireGuard, section-name=wrong, SECTION-NAME=shared, test-url=https://example.test/, custom= #!MACOS-ONLY\r\nOther = wireguard, section-name=shared\r\n";
        let nodes = fixture.write("Nodes.dconf", nodes_source);
        let key = "01".repeat(32);
        let tunnel_source = format!(
            "[WireGuard shared] # header note\r\n# keep tunnel\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\nmtu = 1280 # keep mtu\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\r\n"
        );
        let tunnel = fixture.write("Tunnel.dconf", &tunnel_source);
        let original = profile::proxy_profile_entries(nodes_source)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &nodes,
            &fixture.0.join("cache"),
            None,
            original,
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        assert!(prepared.draft.cached_sources.is_none());
        assert!(snapshot.shared_nodes.is_empty());
        assert_eq!(prepared.original_name, "shared");
        assert_eq!(prepared.target_path, root);
        assert!(prepared.source.starts_with(root_source));
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&nodes).unwrap(), nodes_source);
        let unchanged = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert_eq!(
            unchanged
                .documents
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
            prepared.source
        );
        assert_eq!(
            unchanged
                .documents
                .iter()
                .find(|document| document.path == tunnel)
                .unwrap()
                .source,
            tunnel_source
        );
        let entries = profile::wireguard_profile_entries(&prepared.source, &snapshot.name).unwrap();
        let mtu = entries.iter().find(|entry| entry.key == "mtu").unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(
                snapshot,
                &prepared.draft.definition,
                vec![NamedTunnelSourceDraft {
                    blocks: vec![],
                    path: root.clone(),
                    section: "WireGuard".into(),
                    name: snapshot.name.clone(),
                    changes: vec![],
                    declarations: vec![profile::ProfileEntryValueChange {
                        line: mtu.line,
                        expected_raw_line: mtu.raw_line.clone(),
                        value: "1300".into(),
                    }],
                }],
            ),
            "shared",
        )
        .unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let published = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&published)).unwrap();
        assert_eq!(std::fs::read_to_string(&tunnel).unwrap(), tunnel_source);
        let saved_root = std::fs::read_to_string(&root).unwrap();
        assert!(saved_root.starts_with(root_source));
        assert!(saved_root.contains("mtu = 1300 # keep mtu\r\n"));
        let saved_nodes = std::fs::read_to_string(&nodes).unwrap();
        assert!(saved_nodes.contains("section-name=shared\r\n"));
        assert_eq!(
            profile::proxy_profile_entries(&saved_nodes).unwrap().len(),
            3
        );
        let restored = restore(&plan);
        let rebound = rebind_named_tunnel_proxy_sources_after_rollback(
            &root,
            &nodes,
            &prepared.draft.definition,
            None,
            &plan,
            &restored,
            &snapshot.binding,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert_eq!(std::fs::read_to_string(&nodes).unwrap(), nodes_source);
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        let retried = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(&rebound, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert_eq!(
            retried
                .documents
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
            prepared.source
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn independent_copy_preserves_annotations_through_logical_source_aliases() {
        let fixture = Fixture::new();
        let original = "[Proxy]\r\nOriginal = wireguard, section-name=shared\r\n[WireGuard shared] # root annotation\r\nmtu = 1280 # root field\r\n#!include Fields.dconf\r\n";
        let root = fixture.write("Example.conf", original);
        let child_source = "[WireGuard shared]\r\n# child comment\r\nprefer-ipv6 = true #!MACOS-ONLY\r\nunknown = # empty\r\n";
        let child = fixture.write("Fields.dconf", child_source);
        let alias = fixture.0.join("Access");
        std::os::unix::fs::symlink(&fixture.0, &alias).unwrap();
        let logical_root = alias.join("Example.conf");
        let definition = profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &logical_root,
            &logical_root,
            &fixture.0.join("cache"),
            None,
            definition,
        )
        .await
        .unwrap();
        assert!(prepared.source.contains("# root annotation\r\n"));
        assert!(prepared.source.contains("mtu = 1280 # root field\r\n"));
        assert!(prepared.source.contains(
            "# child comment\r\nprefer-ipv6 = true #!MACOS-ONLY\r\nunknown = # empty\r\n"
        ));
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(plan.documents.iter().any(|document| document.path == root
            && document.source.contains("mtu = 1280 # root field\r\n")));
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        std::fs::remove_file(&alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
    }

    #[tokio::test]
    async fn independent_copy_rejects_changed_origins_shared_destinations_and_incomplete_sources() {
        let fixture = Fixture::new();
        let root_source =
            "[WireGuard shared]\nmtu = 1280\n[Proxy]\nOriginal = wireguard, section-name=shared";
        let root = fixture.write("Example.conf", root_source);
        let original = profile::proxy_profile_entries(root_source)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let prepared = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            original.clone(),
        )
        .await
        .unwrap();
        let snapshot = prepared.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(plan.documents[0].source.contains("[WireGuard WireGuard]"));
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "other"
            )
            .is_err()
        );
        std::fs::write(&root, root_source.replace("1280", "1300")).unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(snapshot, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        let conflicting = format!(
            "{root_source}\nOrphan = wireguard, section-name={}\n",
            snapshot.name.to_ascii_lowercase()
        );
        std::fs::write(&root, conflicting).unwrap();
        let fresh = read_named_tunnel_proxy_sources(&root, &root, &prepared.draft.definition, None)
            .unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(&fresh, &prepared.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        std::fs::write(&root, "[WireGuard shared]\nmtu = 1280\n#!include Fields.dconf\n[Proxy]\nOriginal = wireguard, section-name=shared\n").unwrap();
        fixture.write("Fields.dconf", "[WireGuard shared]\n# leaf comment\nprefer-ipv6 = true #!MACOS-ONLY\n#!include Deep.dconf\n");
        let deep = fixture.write(
            "Deep.dconf",
            "[WireGuard shared]\r\nunknown = # empty value\r\npeer = (public-key=mock-key)\r\n",
        );
        let materialized = prepare_copied_named_tunnel_proxy(
            &root,
            &root,
            &fixture.0.join("cache"),
            None,
            original.clone(),
        )
        .await
        .unwrap();
        let copied = profile::wireguard_profile_entries(
            &materialized.source,
            &materialized.draft.sources.as_ref().unwrap().name,
        )
        .unwrap();
        assert_eq!(
            copied
                .iter()
                .map(|entry| (entry.key.as_str(), entry.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("mtu", "1280"),
                ("prefer-ipv6", "true"),
                ("unknown", ""),
                ("peer", "(public-key=mock-key)")
            ]
        );
        assert!(materialized.source.contains("# leaf comment\n"));
        assert!(materialized.source.contains("unknown = # empty value\r\n"));
        assert_eq!(copied[1].requirement.as_deref(), Some("#!MACOS-ONLY"));
        let multi_snapshot = materialized.draft.sources.as_ref().unwrap();
        let plan = plan_bound_copied_named_tunnel_proxy_edit(
            independent_copy_request(multi_snapshot, &materialized.draft.definition, vec![]),
            "shared",
        )
        .unwrap();
        assert!(
            plan.documents
                .iter()
                .filter(|doc| doc.path != root)
                .all(|doc| doc.source == doc.original)
        );
        std::fs::write(&deep, "[WireGuard shared]\nunknown = changed\n").unwrap();
        assert!(
            plan_bound_copied_named_tunnel_proxy_edit(
                independent_copy_request(multi_snapshot, &materialized.draft.definition, vec![]),
                "shared"
            )
            .is_err()
        );
        std::fs::write(&root, "[Proxy]\nOriginal = wireguard, section-name=shared\n[WireGuard shared]\n#!include https://config.example.test/tunnel\n").unwrap();
        assert!(
            prepare_copied_named_tunnel_proxy(
                &root,
                &root,
                &fixture.0.join("cache"),
                None,
                original
            )
            .await
            .is_err()
        );
        assert!(!fixture.0.join("cache").exists());
    }

    fn publish(plan: &BoundNamedTunnelProxyEditPlan) -> Vec<PublishedNamedTunnelSource> {
        plan.documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let temporary = doc.path.with_extension("publication");
                std::fs::write(&temporary, &doc.source).unwrap();
                std::fs::rename(temporary, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: fingerprint(&doc.path, None).unwrap().identity.unwrap(),
                }
            })
            .collect()
    }

    fn restore(plan: &BoundNamedTunnelProxyEditPlan) -> Vec<PublishedNamedTunnelSource> {
        plan.documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let temporary = doc.path.with_extension("rollback");
                std::fs::write(&temporary, &doc.original).unwrap();
                std::fs::rename(temporary, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: fingerprint(&doc.path, None).unwrap().identity.unwrap(),
                }
            })
            .collect()
    }

    #[test]
    fn rollback_rebind_preserves_draft_preconditions_and_rejects_old_binding() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        publish(&plan);
        let restored = restore(&plan);
        let rebound = rebind_named_tunnel_proxy_sources_after_rollback(
            &root,
            &nodes,
            &definition(),
            None,
            &plan,
            &restored,
            &snapshot.binding,
        )
        .unwrap();
        assert_ne!(rebound.binding, snapshot.binding);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        let retry = plan_bound_named_tunnel_proxy_edit(draft(&rebound, &tunnel, true)).unwrap();
        assert_eq!(
            serde_json::to_value(&retry.documents).unwrap(),
            serde_json::to_value(&plan.documents).unwrap()
        );
        verify_named_tunnel_proxy_edit_sources(&retry, None).unwrap();
        for document in &retry.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
        }
    }

    #[test]
    fn rollback_rebind_requires_restored_bytes_and_exact_transaction_identities() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        let published = publish(&plan);
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &published,
                &snapshot.binding,
            )
            .is_err()
        );
        let restored = restore(&plan);
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &[],
                &snapshot.binding,
            )
            .is_err()
        );
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &published,
                &snapshot.binding,
            )
            .is_err()
        );
        let temporary = fixture.write(
            "replacement.conf",
            &std::fs::read_to_string(&tunnel).unwrap(),
        );
        std::fs::rename(temporary, &tunnel).unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
    }

    #[test]
    fn rollback_rebind_cannot_accept_other_dependency_or_namespace_changes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        publish(&plan);
        let restored = restore(&plan);
        let other = fixture.write(
            "Other.conf",
            "[Proxy]\nExample = tailscale, section-name=shared\n[Tailscale shared]\nmtu=1280\n",
        );
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &other,
                &other,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
        let wrong = profile::parse_proxy_definition("tailscale, section-name=wrong").unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &wrong,
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
        let rules = fixture.0.join("rules.conf");
        let replacement = fixture.write(
            "replacement.conf",
            &std::fs::read_to_string(&rules).unwrap(),
        );
        std::fs::rename(replacement, &rules).unwrap();
        assert!(
            rebind_named_tunnel_proxy_sources_after_rollback(
                &root,
                &nodes,
                &definition(),
                None,
                &plan,
                &restored,
                &snapshot.binding,
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(unix)]
    fn publication_rechecks_candidate_bodies_identities_and_untouched_dependencies() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&[])).is_err());
        fixture.write("rules.conf", "[Rule]\nFINAL,REJECT\n");
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
        fixture.write("rules.conf", "[Rule]\nFINAL,DIRECT\n");
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        let contents = std::fs::read(&tunnel).unwrap();
        let other = fixture.0.join("replacement.conf");
        std::fs::write(&other, contents).unwrap();
        std::fs::rename(other, tunnel).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn publication_rechecks_raw_ruleset_resource_after_async_validation() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        fixture.write(
            "rules.conf",
            "[Rule]\nRULE-SET,domains.list,DIRECT\nFINAL,DIRECT\n",
        );
        let resource = fixture.write("domains.list", "DOMAIN,example.test\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        assert!(!plan.documents.iter().any(|doc| doc.path == resource));
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        fixture.write("domains.list", "DOMAIN,changed.example.test\n");
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn logical_include_retarget_is_rejected_even_for_same_inode_and_contents() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let alias = fixture.0.join("tunnel-link.conf");
        symlink(&tunnel, &alias).unwrap();
        let original = std::fs::read_to_string(&root).unwrap();
        std::fs::write(
            &root,
            original.replace("include tunnel.conf", "include tunnel-link.conf"),
        )
        .unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        verify_named_tunnel_proxy_edit_sources(&plan, None).unwrap();
        let hardlink = fixture.0.join("same-inode.conf");
        std::fs::hard_link(&tunnel, &hardlink).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&hardlink, &alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, None).is_err());
        std::fs::remove_file(&alias).unwrap();
        symlink(&tunnel, &alias).unwrap();
        let identities = publish(&plan);
        verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).unwrap();
        std::fs::remove_file(&hardlink).unwrap();
        std::fs::hard_link(&tunnel, &hardlink).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&hardlink, &alias).unwrap();
        assert!(verify_named_tunnel_proxy_edit_sources(&plan, Some(&identities)).is_err());
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-tunnel-draft-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
        fn write(&self, name: &str, source: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, source).unwrap();
            path
        }
        fn setup(&self) -> (PathBuf, PathBuf, PathBuf) {
            let root = self.write("Example.conf", "[Proxy]\n#!include nodes.conf\n[Tailscale shared]\n#!include tunnel.conf\n[Rule]\n#!include rules.conf\n");
            let nodes = self.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\nOther = Tailscale, section-name=wrong, SECTION-NAME=shared\n");
            let tunnel = self.write(
                "tunnel.conf",
                "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n",
            );
            self.write("rules.conf", "[Rule]\nFINAL,DIRECT\n");
            (root, nodes, tunnel)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn definition() -> ProxyDefinition {
        profile::parse_proxy_definition("tailscale, section-name=shared").unwrap()
    }
    fn draft(
        snapshot: &NamedTunnelProxySources,
        tunnel: &Path,
        acknowledge: bool,
    ) -> BoundNamedTunnelProxyDraft {
        let source = snapshot
            .documents
            .iter()
            .find(|document| document.path == snapshot.proxy_path)
            .unwrap();
        let entry = profile::proxy_profile_entries(&source.original)
            .unwrap()
            .remove(0);
        let mut definition = entry.definition.unwrap();
        definition
            .parameters
            .push(("test-timeout".into(), "3".into()));
        BoundNamedTunnelProxyDraft {
            profile_path: snapshot.profile_path.clone(),
            proxy_path: snapshot.proxy_path.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: tunnel.into(),
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: acknowledge,
        }
    }

    #[test]
    fn binding_covers_local_dependencies_and_shared_references_without_writes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(
            snapshot
                .shared_nodes
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["Example", "Other"]
        );
        assert!(
            snapshot
                .documents
                .iter()
                .any(|document| document.path == fixture.0.join("rules.conf"))
        );
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, false)).is_err());
        let plan = plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).unwrap();
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
            assert!(
                plan.fingerprints
                    .iter()
                    .any(|fingerprint| fingerprint.path == document.path)
            );
        }
        assert_eq!(
            plan.documents
                .iter()
                .find(|document| document.path == tunnel)
                .unwrap()
                .source,
            "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1300\n"
        );
        assert!(
            plan.documents
                .iter()
                .find(|document| document.path == nodes)
                .unwrap()
                .source
                .contains("test-timeout=3")
        );
    }

    #[test]
    fn block_only_edits_require_complete_and_acknowledged_shared_references() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\n#!include nodes.conf\n[WireGuard shared]\n#!include tunnel.conf\n[Rule]\nFINAL,DIRECT\n");
        let nodes = fixture.write("nodes.conf", "[Proxy]\nExample = wireguard, section-name=shared\nOther = wireguard, section-name=shared\n");
        let key = "01".repeat(32);
        let original = format!(
            "[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n[WireGuard shared] # second\nmtu = 1400\n"
        );
        let tunnel = fixture.write("tunnel.conf", &original);
        let definition = profile::parse_proxy_definition("wireguard, section-name=shared").unwrap();
        let request = |snapshot: &NamedTunnelProxySources, acknowledge| {
            let document = snapshot
                .documents
                .iter()
                .find(|doc| doc.path == nodes)
                .unwrap();
            let entry = profile::proxy_profile_entries(&document.original)
                .unwrap()
                .remove(0);
            let blocks = profile::wireguard_editor_blocks(&original, "shared", true).unwrap();
            BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: nodes.clone(),
                installed_dir: None,
                expected_binding: snapshot.binding.clone(),
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: entry.definition.unwrap(),
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: tunnel.clone(),
                    section: "WireGuard".into(),
                    name: "shared".into(),
                    changes: vec![],
                    declarations: vec![],
                    blocks: vec![crate::runtime::WireGuardBlockChange {
                        header_line: blocks[1].header_line,
                        expected_header_raw: blocks[1].header_raw.clone(),
                        changes: vec![ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: "1400".into(),
                            value: Some("1420".into()),
                        }],
                        declarations: vec![],
                    }],
                }],
                acknowledge_shared_references: acknowledge,
            }
        };
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition, None).unwrap();
        assert!(snapshot.references_complete);
        assert_eq!(snapshot.shared_nodes.len(), 2);
        let error = plan_bound_named_tunnel_proxy_edit(request(&snapshot, false))
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("confirm the affected references")
        );
        let plan = plan_bound_named_tunnel_proxy_edit(request(&snapshot, true)).unwrap();
        let candidate = plan
            .documents
            .iter()
            .find(|doc| doc.path == tunnel)
            .unwrap();
        assert_eq!(
            candidate.source,
            original.replace("mtu = 1400", "mtu = 1420")
        );
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
        }
        fixture.write("nodes.conf", "[Proxy]\nExample = wireguard, section-name=shared\n#!include https://config.example.test/nodes\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition, None).unwrap();
        assert!(!snapshot.references_complete);
        let error = plan_bound_named_tunnel_proxy_edit(request(&snapshot, true))
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("Complete node references are unavailable")
        );
        assert_eq!(std::fs::read_to_string(tunnel).unwrap(), original);
    }

    #[test]
    fn unchanged_root_does_not_hide_dependency_changes_or_same_content_replacement() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        fixture.write("rules.conf", "[Rule]\nFINAL,REJECT\n");
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        // Same-content replacement is detected through the file identity,
        // which only POSIX sources record.
        #[cfg(unix)]
        {
            let snapshot =
                read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
            let contents = std::fs::read_to_string(&tunnel).unwrap();
            let replacement = fixture.write("replacement.conf", &contents);
            std::fs::rename(replacement, &tunnel).unwrap();
            assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        }
    }

    #[test]
    fn authoritative_permissions_and_source_membership_reject_client_paths() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let unrelated = fixture.write(
            "unrelated.conf",
            "[Proxy]\nUnrelated = tailscale, section-name=shared\n",
        );
        assert!(read_named_tunnel_proxy_sources(&root, &unrelated, &definition(), None).is_err());
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let mut request = draft(&snapshot, &tunnel, true);
        request.tunnel_sources[0].path = unrelated;
        assert!(plan_bound_named_tunnel_proxy_edit(request).is_err());
        fixture.write("tunnel.conf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(
            snapshot
                .tunnel_sources
                .iter()
                .find(|source| source.path == tunnel)
                .unwrap()
                .read_only
        );
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        fixture.write("nodes.conf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy]\nExample = tailscale, section-name=shared\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(snapshot.proxy_read_only);
        let mut request = draft(&snapshot, &tunnel, true);
        request.tunnel_sources.clear();
        assert!(plan_bound_named_tunnel_proxy_edit(request).is_err());
    }

    #[test]
    fn unresolved_remote_references_are_visible_and_cannot_approve_tunnel_changes() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        fixture.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\n#!include https://config.example.test/nodes\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(!snapshot.references_complete);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        fixture.write("nodes.conf", "[Proxy]\nExample = tailscale, section-name=shared\nInvalid = http, proxy.example.test, invalid\n");
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        assert!(!snapshot.references_complete);
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
    }

    #[test]
    fn new_node_and_new_named_section_share_a_single_guarded_plan() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "# keep\r\n[Rule]\r\nFINAL,DIRECT\r\n");
        let definition = profile::parse_proxy_definition("tailscale, section-name=new").unwrap();
        let snapshot = read_named_tunnel_proxy_sources(&root, &root, &definition, None).unwrap();
        let plan = plan_bound_named_tunnel_proxy_edit(BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.binding,
            mutation: ProxyDraftMutation::Add {
                name: "Example".into(),
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: root.clone(),
                section: "Tailscale".into(),
                name: "new".into(),
                changes: vec![ProfileValueChange {
                    key: "auth-key".into(),
                    expected_value: "".into(),
                    value: Some("mock-secret".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: false,
        })
        .unwrap();
        assert_eq!(plan.documents.len(), 1);
        assert!(plan.documents[0].source.contains("[Tailscale new]\r\n"));
        assert!(
            plan.documents[0]
                .source
                .contains("Example = tailscale, section-name=new\r\n")
        );
        assert_eq!(
            std::fs::read_to_string(root).unwrap(),
            plan.documents[0].original
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tailscale_graph_authorization_checks_virtual_source_ownership() {
        use crate::named_tunnel::editor::ProxyDraftMutation;
        use crate::named_tunnel::sources::{BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft};
        let fixture = Fixture::new();
        use crate::section::preview::EditorTestSources;
        use std::fs;
        let root = fixture.0.join("Root.conf");
        let leaf = fixture.0.join("Tunnel.conf");
        let cache = fixture.0.join("cache");
        let text = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        fs::write(&leaf, "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
            &root,
            &root,
            &cache,
            None,
            entry.definition.clone().unwrap(),
        )
        .await
        .unwrap();
        let graph = std::sync::Arc::new(prepared.graph);
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let dependency = EditorNamedTunnelDraft {
            draft: BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding.clone(),
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition: prepared.definition.clone(),
                },
                tunnel_sources: Vec::new(),
                acknowledge_shared_references: false,
            },
            original_name: None,
            copy_graph: Some(graph.clone()),
        };
        let candidate =
            named_tunnel_draft_namespace(&sources, &prepared.definition, dependency, None)
                .await
                .unwrap();
        validate_tailscale_authorization_source(
            &sources,
            &root,
            &prepared.definition,
            &candidate.profile,
            Some(&graph),
        )
        .await
        .unwrap();
        assert!(
            validate_tailscale_authorization_source(
                &sources,
                &root,
                &prepared.definition,
                &candidate.profile,
                None
            )
            .await
            .is_err()
        );
        let mut foreign = candidate.profile.clone();
        let name = &prepared.sources.sources.name;
        let section = foreign
            .sections
            .iter_mut()
            .find(|section| section.name == "Tailscale" && section.arg.as_ref() == Some(name))
            .unwrap();
        section.file = Some(leaf.canonicalize().unwrap());
        assert!(
            validate_tailscale_authorization_source(
                &sources,
                &root,
                &prepared.definition,
                &foreign,
                Some(&graph)
            )
            .await
            .is_err()
        );
        assert!(
            validate_tailscale_authorization_source(
                &sources,
                &leaf,
                &prepared.definition,
                &candidate.profile,
                Some(&graph)
            )
            .await
            .is_err()
        );
        let target = &graph.graph().new_documents[0].path;
        assert!(!target.exists());
        fs::write(target, "foreign").unwrap();
        assert!(
            validate_tailscale_authorization_source(
                &sources,
                &root,
                &prepared.definition,
                &candidate.profile,
                Some(&graph)
            )
            .await
            .is_err()
        );
        fs::remove_file(target).unwrap();
        validate_tailscale_authorization_source(
            &sources,
            &root,
            &prepared.definition,
            &candidate.profile,
            Some(&graph),
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
    }
}
