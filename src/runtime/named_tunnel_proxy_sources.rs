//! Bind local node/tunnel drafts to physical sources and file identities.
//! Cached and running namespaces require a separate complete-source binding.

use super::named_tunnel_proxy_editor::{
    NamedTunnelProxyDraft, NamedTunnelSourceDraft, ProxyDraftMutation, plan_named_tunnel_proxy_edit,
};
use super::profile_file_management::{ProfileFileFingerprint, fingerprint};
use crate::profile::{self, PolicyFileEdit, ProxyDefinition};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub struct NamedTunnelPhysicalSource {
    pub path: PathBuf,
    pub display_path: PathBuf,
    pub read_only: bool,
    pub local_declarations: usize,
}

#[derive(Serialize)]
pub struct NamedTunnelSharedNode {
    pub path: PathBuf,
    pub line: usize,
    pub name: String,
    pub requirement: Option<String>,
}

#[derive(Serialize)]
pub struct NamedTunnelProxySources {
    pub profile_path: PathBuf,
    pub proxy_path: PathBuf,
    pub section: String,
    pub name: String,
    pub proxy_read_only: bool,
    pub tunnel_sources: Vec<NamedTunnelPhysicalSource>,
    pub documents: Vec<PolicyFileEdit>,
    pub fingerprints: Vec<ProfileFileFingerprint>,
    pub shared_nodes: Vec<NamedTunnelSharedNode>,
    pub references_complete: bool,
    pub binding: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundNamedTunnelProxyDraft {
    pub profile_path: PathBuf,
    pub proxy_path: PathBuf,
    pub installed_dir: Option<PathBuf>,
    pub expected_binding: String,
    pub mutation: ProxyDraftMutation,
    pub tunnel_sources: Vec<NamedTunnelSourceDraft>,
    #[serde(default)]
    pub acknowledge_shared_references: bool,
}

#[derive(Serialize)]
pub struct BoundNamedTunnelProxyEditPlan {
    pub documents: Vec<PolicyFileEdit>,
    pub fingerprints: Vec<ProfileFileFingerprint>,
    pub section: String,
    pub name: String,
    pub binding: String,
}

/// Reads only physical configuration text and metadata. It neither downloads
/// sources nor starts a tunnel, login flow or runtime.
pub fn read_named_tunnel_proxy_sources(
    profile_path: &Path,
    proxy_path: &Path,
    definition: &ProxyDefinition,
    installed_dir: Option<&Path>,
) -> Result<NamedTunnelProxySources> {
    ensure!(
        profile_path.is_absolute() && proxy_path.is_absolute(),
        "Configuration paths must be absolute"
    );
    let section = match definition.protocol.to_ascii_lowercase().as_str() {
        "wireguard" => "WireGuard",
        "tailscale" => "Tailscale",
        _ => return Err(anyhow!("Node does not reference a named tunnel")),
    };
    let name = profile::proxy_editor_presentation(definition)
        .and_then(|presentation| presentation.effective_section_name)
        .ok_or_else(|| anyhow!("Node has no effective named tunnel reference"))?;
    let proxy = profile::profile_section_source_catalog(profile_path, "Proxy", None)
        .map_err(|_| anyhow!("Node sources are unavailable; reopen the editor"))?;
    let tunnel = profile::profile_section_source_catalog(profile_path, section, Some(&name))
        .map_err(|_| anyhow!("Named tunnel sources are unavailable; reopen the editor"))?;
    let canonical_proxy = proxy_path
        .canonicalize()
        .map_err(|_| anyhow!("Node source is unavailable"))?;
    let selected = proxy
        .sources
        .iter()
        .find(|source| source.path == canonical_proxy)
        .ok_or_else(|| anyhow!("Selected file is not a node source for this configuration"))?;
    let namespace =
        super::profile_section_preview::file_editor_namespace_info(profile_path, installed_dir)?;
    let mut references_complete = !proxy.has_remote_sources
        && !tunnel.has_remote_sources
        && namespace["requires_cached_validation"] == false;
    let mut snapshots = BTreeMap::new();
    for document in proxy.documents.iter().chain(&tunnel.documents) {
        if let Some(original) = snapshots.insert(document.path.clone(), document.original.clone()) {
            ensure!(
                original == document.original,
                "Configuration sources changed; reopen the editor"
            );
        }
    }
    let mut dependency_fingerprints = Vec::new();
    if references_complete {
        let dependencies = super::profile_import::local_profile_dependencies(profile_path)
            .map_err(|_| {
                anyhow!("Configuration dependencies are unavailable; reopen the editor")
            })?;
        for (path, bytes) in dependencies.documents {
            dependency_fingerprints.push(
                fingerprint(&path, Some(&bytes)).map_err(|_| {
                    anyhow!("Configuration dependencies changed; reopen the editor")
                })?,
            );
            if dependencies.configurations.contains(&path) {
                let canonical = path
                    .canonicalize()
                    .map_err(|_| anyhow!("Configuration dependency is unavailable"))?;
                let original = String::from_utf8(bytes)
                    .map_err(|_| anyhow!("Configuration source is not UTF-8"))?;
                if let Some(previous) = snapshots.insert(canonical, original.clone()) {
                    ensure!(
                        previous == original,
                        "Configuration sources changed; reopen the editor"
                    );
                }
            }
        }
    }
    ensure!(
        snapshots.len() <= 128
            && snapshots.values().map(String::len).sum::<usize>() <= 32 * 1024 * 1024,
        "Configuration sources exceed the draft limit"
    );
    let documents: Vec<_> = snapshots
        .into_iter()
        .map(|(path, original)| PolicyFileEdit {
            path,
            source: original.clone(),
            original,
        })
        .collect();
    let mut fingerprints = documents
        .iter()
        .map(|document| {
            fingerprint(&document.path, Some(document.original.as_bytes()))
                .map_err(|_| anyhow!("Configuration sources changed; reopen the editor"))
        })
        .collect::<Result<Vec<_>>>()?;
    fingerprints.extend(dependency_fingerprints);
    fingerprints.sort_by(|a, b| a.path.cmp(&b.path));
    for pair in fingerprints.windows(2) {
        ensure!(
            pair[0].path != pair[1].path || pair[0] == pair[1],
            "Configuration identity changed during discovery"
        );
    }
    fingerprints.dedup_by(|a, b| a.path == b.path);
    let mut shared_nodes = Vec::new();
    for source in &proxy.sources {
        let document = documents
            .iter()
            .find(|document| document.path == source.path)
            .ok_or_else(|| anyhow!("Node source snapshot is missing"))?;
        for entry in profile::proxy_profile_entries(&document.original)
            .map_err(|_| anyhow!("Invalid node declarations"))?
        {
            let Some(definition) = entry.definition else {
                references_complete = false;
                continue;
            };
            if definition.protocol.eq_ignore_ascii_case(section)
                && profile::proxy_editor_presentation(&definition)
                    .and_then(|presentation| presentation.effective_section_name)
                    .as_deref()
                    == Some(&name)
            {
                shared_nodes.push(NamedTunnelSharedNode {
                    path: source.path.clone(),
                    line: entry.line,
                    name: entry.name,
                    requirement: entry.requirement,
                });
            }
        }
    }
    let tunnel_sources = tunnel
        .sources
        .into_iter()
        .map(|source| NamedTunnelPhysicalSource {
            path: source.path,
            display_path: source.display_path,
            read_only: source.read_only,
            local_declarations: source.local_declarations,
        })
        .collect();
    let mut snapshot = NamedTunnelProxySources {
        profile_path: profile_path.into(),
        proxy_path: canonical_proxy,
        section: section.into(),
        name,
        proxy_read_only: selected.read_only,
        tunnel_sources,
        documents,
        fingerprints,
        shared_nodes,
        references_complete,
        binding: String::new(),
    };
    snapshot.binding = hex::encode(Sha256::digest(serde_json::to_vec(&snapshot)?));
    recheck_fingerprints(&snapshot.fingerprints)?;
    ensure!(
        proxy_path.canonicalize().ok().as_ref() == Some(&snapshot.proxy_path),
        "Node source path changed; reopen the editor"
    );
    Ok(snapshot)
}

fn recheck_fingerprints(fingerprints: &[ProfileFileFingerprint]) -> Result<()> {
    for expected in fingerprints {
        ensure!(
            fingerprint(&expected.path, None)
                .map_err(|_| anyhow!("Configuration source is unavailable"))?
                == *expected,
            "Configuration source identity or contents changed; reopen the editor"
        );
    }
    Ok(())
}

/// Rebuild from disk, rather than trusting client-supplied permissions or text.
/// The native publisher must still validate the full candidate namespace and
/// use these identities in its guarded all-document transaction.
pub fn plan_bound_named_tunnel_proxy_edit(
    draft: BoundNamedTunnelProxyDraft,
) -> Result<BoundNamedTunnelProxyEditPlan> {
    let snapshot = read_named_tunnel_proxy_sources(
        &draft.profile_path,
        &draft.proxy_path,
        draft.mutation.definition(),
        draft.installed_dir.as_deref(),
    )?;
    ensure!(
        snapshot.binding == draft.expected_binding,
        "Configuration sources changed; reopen the editor"
    );
    ensure!(!snapshot.proxy_read_only, "Node source is read-only");
    let modifies_tunnel = draft
        .tunnel_sources
        .iter()
        .any(|source| !source.changes.is_empty() || !source.declarations.is_empty());
    if modifies_tunnel {
        ensure!(
            snapshot.references_complete,
            "Complete node references are unavailable; repair or resolve the configuration sources before editing named tunnel fields"
        );
        let other_nodes = snapshot
            .shared_nodes
            .iter()
            .any(|node| match &draft.mutation {
                ProxyDraftMutation::Update { line, .. } => {
                    node.path != snapshot.proxy_path || node.line != *line
                }
                ProxyDraftMutation::Add { .. } | ProxyDraftMutation::Duplicate { .. } => true,
            });
        ensure!(
            !other_nodes || draft.acknowledge_shared_references,
            "Named tunnel fields are shared with other nodes; confirm the affected references"
        );
    }
    for source in &draft.tunnel_sources {
        ensure!(
            snapshot
                .tunnel_sources
                .iter()
                .any(|physical| physical.path == source.path && !physical.read_only),
            "Tunnel source is read-only or no longer belongs to this configuration"
        );
    }
    let plan = plan_named_tunnel_proxy_edit(NamedTunnelProxyDraft {
        documents: snapshot.documents,
        proxy_path: snapshot.proxy_path,
        mutation: draft.mutation,
        tunnel_sources: draft.tunnel_sources,
    })?;
    recheck_fingerprints(&snapshot.fingerprints)?;
    Ok(BoundNamedTunnelProxyEditPlan {
        documents: plan.documents,
        fingerprints: snapshot.fingerprints,
        section: plan.section,
        name: plan.name,
        binding: snapshot.binding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileValueChange;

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
    fn unchanged_root_does_not_hide_dependency_changes_or_same_content_replacement() {
        let fixture = Fixture::new();
        let (root, nodes, tunnel) = fixture.setup();
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        fixture.write("rules.conf", "[Rule]\nFINAL,REJECT\n");
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
        let snapshot = read_named_tunnel_proxy_sources(&root, &nodes, &definition(), None).unwrap();
        let contents = std::fs::read_to_string(&tunnel).unwrap();
        let replacement = fixture.write("replacement.conf", &contents);
        std::fs::rename(replacement, &tunnel).unwrap();
        #[cfg(unix)]
        assert!(plan_bound_named_tunnel_proxy_edit(draft(&snapshot, &tunnel, true)).is_err());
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
}
