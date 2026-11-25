mod managed_and_unlink;
mod named_tunnel_copy;

use super::*;

struct Fixture {
    root: PathBuf,
    path: PathBuf,
    upstream: PathBuf,
    cache: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-unlink-transaction-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let path = root.join("Linked.conf");
        let upstream = root.join("Original.conf");
        let cache = root.join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(
            &path,
            "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
        )
        .unwrap();
        std::fs::write(
            &upstream,
            "[Proxy]\n# source annotation\nOne = direct #!MACOS-ONLY\n",
        )
        .unwrap();
        Self {
            root,
            path,
            upstream,
            cache,
        }
    }
    async fn plan(&self, name: &str) -> CachedProfileUnlinkPlan {
        plan_cached_profile_unlink(
            &self.path,
            &self.cache,
            None,
            &LinkedProfileSection {
                name: name.into(),
                arg: None,
            },
            None,
        )
        .await
        .unwrap()
    }
    fn publish(&self, plan: &CachedProfileUnlinkPlan) -> [u64; 2] {
        let temporary = self.root.join("OwnedPublication.conf");
        std::fs::write(&temporary, &plan.document.source).unwrap();
        std::fs::rename(&temporary, &self.path).unwrap();
        spike_fs::identity::path_identity(&self.path)
            .unwrap()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn independent_graph_copy_binds_new_root_without_replacing_original() {
    verify_graph_copy(None).await;
}

#[cfg(unix)]
#[tokio::test]
async fn linked_graph_copy_keeps_selected_proxy_synchronized_and_other_graphs_independent() {
    verify_graph_copy(Some("Proxy")).await;
}

#[cfg(unix)]
#[tokio::test]
async fn linked_graph_copy_preserves_synchronized_general_and_rule_conditions() {
    verify_graph_copy(Some("General")).await;
    verify_graph_copy(Some("Rule")).await;
}

#[cfg(unix)]
async fn verify_graph_copy(synchronized_section: Option<&str>) {
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
    use std::io::Write;
    let fixture = Fixture::new();
    let original = "[General]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Proxy]\r\n#!include Original.conf\r\nTwo = direct\r\n[Rule]\r\n#!include Original.conf //!REQUIREMENT CORE_VERSION<0\r\n";
    let upstream = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nRULE-SET,sub/routes.rules,One\r\nFINAL,One\r\n";
    std::fs::create_dir(fixture.root.join("sub")).unwrap();
    let resource = fixture.root.join("sub/routes.rules");
    let resource_source = "DOMAIN,route.example.test\n";
    std::fs::write(&resource, resource_source).unwrap();
    std::fs::write(&fixture.path, original).unwrap();
    std::fs::write(&fixture.upstream, upstream).unwrap();
    let target = fixture.root.join("Independent.conf");
    let synchronized = if let Some(name) = synchronized_section {
        vec![LinkedProfileSection {
            name: name.into(),
            arg: None,
        }]
    } else {
        Vec::new()
    };
    let prepared = prepare_cached_linked_graph_copy(
        &fixture.path,
        &target,
        &fixture.cache,
        None,
        &synchronized,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        prepared.creations().len(),
        if synchronized_section.is_some() { 2 } else { 3 }
    );
    assert_eq!(
        prepared.source().contains(&format!(
            "[Proxy]\r\n#!include {}\r\n",
            fixture.path.file_name().unwrap().to_str().unwrap()
        )),
        synchronized_section == Some("Proxy")
    );
    if synchronized_section != Some("General") {
        assert!(prepared.source().contains("#!MACOS-ONLY\r\n"));
    }
    if synchronized_section != Some("Rule") {
        assert!(
            prepared
                .source()
                .contains("//!REQUIREMENT CORE_VERSION<0\r\n")
        );
    }
    assert_eq!(prepared.target(), target);
    assert!(!target.exists());
    assert!(
        prepared
            .creations()
            .iter()
            .all(|document| !document.path.exists())
    );
    let mut receipts = Vec::new();
    for (path, source) in prepared
        .creations()
        .iter()
        .map(|document| (document.path.as_path(), document.source.as_str()))
        .chain(std::iter::once((prepared.target(), prepared.source())))
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(source.as_bytes()).unwrap();
        receipts.push(PublishedProfileSource {
            path: path.into(),
            identity: spike_fs::identity::file_identity(&file).unwrap().unwrap(),
        });
    }
    assert!(
        verify_cached_profile_graph_copy(
            &prepared,
            ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
        )
        .await
        .is_err()
    );
    let binding =
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .unwrap();
    assert!(!binding.is_empty());
    std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
    assert!(
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .is_err()
    );
    std::fs::write(&resource, resource_source).unwrap();
    verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        upstream
    );
    std::fs::write(
        &fixture.upstream,
        upstream
            .replace("One = direct", "One = reject")
            .replace("loglevel = info", "loglevel = warning")
            .replace("FINAL,One", "FINAL,DIRECT"),
    )
    .unwrap();
    let parsed = profile::parse_file(&target, &ParseOptions::default()).unwrap();
    let proxy = parsed
        .sections
        .iter()
        .find(|section| section.name == "Proxy")
        .unwrap();
    let expected = if synchronized_section == Some("Proxy") {
        "reject"
    } else {
        "direct"
    };
    assert!(matches!(&proxy.entries[0], profile::Entry::Named { body, .. } if body == expected));
    let general = parsed
        .sections
        .iter()
        .find(|section| section.name == "General")
        .unwrap();
    let expected = if synchronized_section == Some("General") {
        "warning"
    } else {
        "info"
    };
    assert!(
        matches!(&general.entries[0], profile::Entry::KeyValue { value, .. } if value == expected)
    );
    let rules = parsed
        .sections
        .iter()
        .find(|section| section.name == "Rule")
        .unwrap();
    let expected = if synchronized_section == Some("Rule") {
        "FINAL,DIRECT"
    } else {
        "FINAL,One"
    };
    assert!(
        matches!(rules.entries.last().unwrap(), profile::Entry::List { value, .. } if value == expected)
    );
    assert!(
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .is_err()
    );
    std::fs::write(&fixture.upstream, upstream).unwrap();
    verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
        .await
        .unwrap();
    let owned = fixture.root.join("OwnedCopy.conf");
    std::fs::rename(&target, &owned).unwrap();
    std::fs::write(&target, prepared.source()).unwrap();
    assert!(
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .await
            .is_err()
    );
    std::fs::remove_file(&target).unwrap();
    std::fs::rename(owned, &target).unwrap();
    assert!(
        verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Restored(&[]))
            .await
            .is_err()
    );
    for receipt in &receipts {
        std::fs::remove_file(&receipt.path).unwrap();
    }
    verify_cached_profile_graph_copy(&prepared, ProfileSourceEditPhase::Restored(&[]))
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        upstream
    );
    std::fs::write(&target, "keep").unwrap();
    assert!(
        prepare_cached_profile_graph_copy(&fixture.path, &target, &fixture.cache, None, None)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
}

#[cfg(unix)]
#[tokio::test]
async fn section_graph_composition_validates_shared_sources_resources_and_publication() {
    let fixture = Fixture::new();
    let sub = fixture.root.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let shared = sub.join("Shared.dconf");
    let leaf = sub.join("Leaf.dconf");
    let resource = sub.join("routes.rules");
    let source = "[General]\r\n#!include sub/Shared.dconf #!MACOS-ONLY\r\n[Proxy]\r\n#!include sub/Shared.dconf\r\n[Rule]\r\n#!include sub/Shared.dconf //!REQUIREMENT CORE_VERSION<0\r\n";
    let shared_source = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\n#!include Leaf.dconf #!IOS-ONLY\r\n";
    let leaf_source = "[Rule]\r\nRULE-SET,routes.rules,DIRECT\r\nFINAL,One\r\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&shared, shared_source).unwrap();
    std::fs::write(&leaf, leaf_source).unwrap();
    std::fs::write(&resource, "DOMAIN,route.example.test\n").unwrap();
    let sections = [
        LinkedProfileSection {
            name: "General".into(),
            arg: None,
        },
        LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        },
    ];
    let prepared =
        prepare_cached_profile_sections_graph(&fixture.path, &fixture.cache, None, &sections, None)
            .await
            .unwrap();
    assert_eq!(prepared.graph.new_documents.len(), 3);
    assert!(
        prepared
            .graph
            .root
            .source
            .contains("[Proxy]\r\n#!include sub/Shared.dconf\r\n")
    );
    assert!(prepared.graph.root.source.contains("#!MACOS-ONLY\r\n"));
    assert!(
        prepared
            .graph
            .root
            .source
            .contains("//!REQUIREMENT CORE_VERSION<0\r\n")
    );
    assert!(
        prepared
            .graph
            .new_documents
            .iter()
            .any(|document| document.source.contains("RULE-SET,sub/routes.rules,DIRECT"))
    );
    assert!(
        prepared
            .graph
            .new_documents
            .iter()
            .any(|document| document.source.contains("#!IOS-ONLY\r\n"))
    );
    assert!(
        prepared
            .graph
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
    verify_cached_profile_section_graph(&prepared)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&shared).unwrap(), shared_source);
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    assert!(
        prepare_cached_profile_sections_graph(&fixture.path, &fixture.cache, None, &[], None)
            .await
            .is_err()
    );
    assert!(
        prepare_cached_profile_sections_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &[sections[0].clone(), sections[0].clone()],
            None
        )
        .await
        .is_err()
    );
    let receipts = publish_section_graph(&fixture, &prepared);
    verify_section_graph_publication(&prepared, &receipts)
        .await
        .unwrap();
    std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
    assert!(
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .is_err()
    );
    std::fs::write(&resource, "DOMAIN,route.example.test\n").unwrap();
    let restored = fixture.root.join("GraphRestoration.conf");
    std::fs::write(&restored, source).unwrap();
    std::fs::rename(restored, &fixture.path).unwrap();
    let restored = [crate::profile_source_edit::PublishedProfileSource {
        path: fixture.path.clone(),
        identity: spike_fs::identity::path_identity(&fixture.path)
            .unwrap()
            .unwrap(),
    }];
    assert!(
        verify_section_graph_restoration(&prepared, &restored)
            .await
            .is_err()
    );
    for document in &prepared.graph.new_documents {
        std::fs::remove_file(&document.path).unwrap();
    }
    assert_eq!(
        verify_section_graph_restoration(&prepared, &restored)
            .await
            .unwrap()["valid"],
        true
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
}

#[cfg(unix)]
fn publish_section_graph(
    fixture: &Fixture,
    prepared: &CachedProfileSectionGraphPreparation,
) -> Vec<crate::profile_source_edit::PublishedProfileSource> {
    use crate::profile_source_edit::PublishedProfileSource;
    use std::io::Write;
    let mut receipts = Vec::new();
    for document in &prepared.graph.new_documents {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&document.path)
            .unwrap();
        file.write_all(document.source.as_bytes()).unwrap();
        receipts.push(PublishedProfileSource {
            path: document.path.clone(),
            identity: spike_fs::identity::file_identity(&file).unwrap().unwrap(),
        });
    }
    let temporary = fixture.root.join("GraphPublication.conf");
    std::fs::write(&temporary, &prepared.graph.root.source).unwrap();
    std::fs::rename(temporary, &fixture.path).unwrap();
    receipts.insert(
        0,
        PublishedProfileSource {
            path: fixture.path.clone(),
            identity: spike_fs::identity::path_identity(&fixture.path)
                .unwrap()
                .unwrap(),
        },
    );
    receipts
}

#[cfg(unix)]
#[tokio::test]
async fn section_graph_files_require_all_publication_identities_and_original_absence() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.upstream,
        "[Proxy]\n#!include Leaf.conf #!MACOS-ONLY\n",
    )
    .unwrap();
    std::fs::write(fixture.root.join("Leaf.conf"), "[Proxy]\nOne = direct\n").unwrap();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    assert_eq!(prepared.graph.new_documents.len(), 2);
    verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).unwrap();
    let copy = &prepared.graph.new_documents[0];
    std::fs::write(&copy.path, "").unwrap();
    assert!(verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).is_err());
    std::fs::remove_file(&copy.path).unwrap();
    let receipts = publish_section_graph(&fixture, &prepared);
    verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts)).unwrap();
    assert!(verify_section_graph_files(&prepared, ProfileSourceEditPhase::Original).is_err());
    assert_eq!(
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .unwrap()["valid"],
        true
    );
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts[1..]))
            .is_err()
    );
    assert!(
        verify_section_graph_files(
            &prepared,
            ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
        )
        .is_err()
    );
    std::fs::write(&copy.path, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .is_err()
    );
    std::fs::write(&copy.path, &copy.source).unwrap();
    verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts)).unwrap();
    let foreign = fixture.root.join("Replacement.dconf");
    std::fs::write(&foreign, &copy.source).unwrap();
    std::fs::rename(&foreign, &copy.path).unwrap();
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts))
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        prepared
            .sources
            .iter()
            .find(|source| source.path == fixture.upstream)
            .unwrap()
            .original
    );
}

#[cfg(unix)]
#[tokio::test]
async fn section_graph_files_verify_restore_and_do_not_remove_remaining_copies() {
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
    let fixture = Fixture::new();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    let receipts = publish_section_graph(&fixture, &prepared);
    verify_section_graph_files(&prepared, ProfileSourceEditPhase::Published(&receipts)).unwrap();
    let restored = fixture.root.join("GraphRestoration.conf");
    std::fs::write(&restored, &prepared.graph.root.original).unwrap();
    std::fs::rename(restored, &fixture.path).unwrap();
    let restored = [PublishedProfileSource {
        path: fixture.path.clone(),
        identity: spike_fs::identity::path_identity(&fixture.path)
            .unwrap()
            .unwrap(),
    }];
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored)).is_err()
    );
    for document in &prepared.graph.new_documents {
        assert!(document.path.exists());
        std::fs::remove_file(&document.path).unwrap();
    }
    verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored)).unwrap();
    assert_eq!(
        verify_section_graph_restoration(&prepared, &restored)
            .await
            .unwrap()["valid"],
        true
    );
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&receipts)).is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&fixture.path).unwrap(),
        prepared.graph.root.original
    );
    let copy = &prepared.graph.new_documents[0];
    std::fs::write(&copy.path, "mock replacement").unwrap();
    assert!(
        verify_section_graph_files(&prepared, ProfileSourceEditPhase::Restored(&restored)).is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&copy.path).unwrap(),
        "mock replacement"
    );
}

#[tokio::test]
async fn section_graph_preparation_preserves_unlink_editing_boundaries() {
    let fixture = Fixture::new();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let before = std::fs::read(&fixture.path).unwrap();
    for (cache, installed) in [
        (&fixture.root, None),
        (&fixture.cache, Some(fixture.root.as_path())),
    ] {
        let error =
            prepare_cached_profile_section_graph(&fixture.path, cache, installed, &section, None)
                .await
                .err()
                .expect("protected root accepted");
        assert!(
            error.to_string().contains("cannot be unlinked in place"),
            "{error}"
        );
    }
    let invalid = LinkedProfileSection {
        name: "InvalidSection".into(),
        arg: None,
    };
    assert!(
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &invalid, None)
            .await
            .is_err()
    );
    let managed = format!(
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n{}",
        String::from_utf8(before.clone()).unwrap()
    );
    std::fs::write(&fixture.path, &managed).unwrap();
    let error =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .err()
            .expect("managed root accepted");
    assert!(
        error
            .to_string()
            .contains("Convert the managed configuration"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), managed);
    std::fs::write(&fixture.path, "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n").unwrap();
    let error =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .err()
            .expect("already local section accepted");
    assert!(
        error.to_string().contains("no longer synchronized"),
        "{error}"
    );
    assert!(!std::fs::read_dir(&fixture.root).unwrap().any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|extension| extension == "dconf")
    }));
}

#[cfg(unix)]
#[tokio::test]
async fn section_graph_publication_keeps_guards_on_detached_original_sources() {
    let fixture = Fixture::new();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    let receipts = publish_section_graph(&fixture, &prepared);
    verify_section_graph_publication(&prepared, &receipts)
        .await
        .unwrap();
    std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
    verify_section_graph_files(
        &prepared,
        crate::profile_source_edit::ProfileSourceEditPhase::Published(&receipts),
    )
    .unwrap();
    let error = verify_section_graph_publication(&prepared, &receipts)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("original dependencies changed"),
        "{error}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn section_graph_publication_verifies_retained_remote_sources_and_cache_handoff() {
    let fixture = Fixture::new();
    let url = "https://sources.example.test/managed?token=mock-secret";
    let source = format!("[Proxy]\n#!include {url} #!MACOS-ONLY\n[Rule]\n#!include {url}\n");
    let body = "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
    std::fs::write(&fixture.path, &source).unwrap();
    let cached = remote_cache::cache_file(&fixture.cache, "include", url);
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, body).unwrap();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    assert!(
        prepared
            .graph
            .root
            .source
            .contains(&format!("[Rule]\n#!include {url}\n"))
    );
    let receipts = publish_section_graph(&fixture, &prepared);
    verify_section_graph_publication(&prepared, &receipts)
        .await
        .unwrap();
    let next = crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
        .await
        .unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    assert!(
        verify_section_graph_publication(&prepared, &receipts)
            .await
            .is_err()
    );
    verify_section_graph_cache_handoff(&prepared, &receipts)
        .await
        .unwrap();
    let successor = remote_cache::cache_file(next.directory(), "include", url);
    // Generations can share hardlinks; cache updates replace the entry.
    let replacement = fixture.root.join("CacheReplacement.tmp");
    std::fs::write(&replacement, format!("{body}# changed cache source\n")).unwrap();
    std::fs::rename(replacement, &successor).unwrap();
    let error = verify_section_graph_cache_handoff(&prepared, &receipts)
        .await
        .unwrap_err();
    assert!(!error.to_string().contains("mock-secret"));
    assert_eq!(std::fs::read_to_string(&cached).unwrap(), body);
}

#[tokio::test]
async fn section_graph_preparation_applies_modules_without_copying_overlays() {
    let fixture = Fixture::new();
    let modules = fixture.root.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = debug\n",
        )
        .unwrap();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared = prepare_cached_profile_section_graph(
        &fixture.path,
        &fixture.cache,
        Some(&modules),
        &section,
        None,
    )
    .await
    .unwrap();
    let graph = prepared.graph();
    assert!(!graph.root.source.contains("loglevel"));
    assert!(
        graph
            .new_documents
            .iter()
            .all(|document| !document.source.contains("loglevel"))
    );
    let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
    sources.extend(
        graph
            .new_documents
            .iter()
            .map(|document| (document.path.clone(), document.source.clone())),
    );
    let parsed = profile::parse_planned_profile(
        &fixture.path,
        &ParseOptions::default(),
        sources,
        HashMap::new(),
    )
    .unwrap();
    let candidate = remote_include::apply_loaded_modules(
        parsed,
        &fixture.path,
        &ParseOptions::default(),
        Some(&modules),
        None,
    )
    .unwrap();
    assert!(
        profile::profile_section_view_source(&candidate, "General", None, None)
            .unwrap()
            .contains("debug")
    );
    assert_eq!(
        prepared.preview.candidate_digest,
        profile_digest(&candidate).unwrap()
    );
    verify_cached_profile_section_graph(&prepared)
        .await
        .unwrap();
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = warning\n",
        )
        .unwrap();
    assert!(
        verify_cached_profile_section_graph(&prepared)
            .await
            .is_err()
    );
    assert!(
        prepared
            .graph()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
}

#[tokio::test]
async fn section_graph_preparation_rejects_resource_relocation_shadowed_by_a_module() {
    let fixture = Fixture::new();
    let nested = fixture.root.join("Nested");
    std::fs::create_dir(&nested).unwrap();
    let source =
        "[Proxy]\nOne = direct\n[Rule]\n#!include Nested/Child.conf #!MACOS-ONLY\nFINAL,One\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(
        nested.join("Child.conf"),
        "[Rule]\nRULE-SET,rules.list,One\n",
    )
    .unwrap();
    std::fs::write(nested.join("rules.list"), "DOMAIN,original.example.test\n").unwrap();
    let modules = fixture.root.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[Ruleset Nested/rules.list]\nDOMAIN,other.example.test\n",
        )
        .unwrap();
    let section = LinkedProfileSection {
        name: "Rule".into(),
        arg: None,
    };
    let error = prepare_cached_profile_section_graph(
        &fixture.path,
        &fixture.cache,
        Some(&modules),
        &section,
        None,
    )
    .await
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("expanded rule resources"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert!(!std::fs::read_dir(&fixture.root).unwrap().any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|extension| extension == "dconf")
    }));
}

#[tokio::test]
async fn section_graph_preparation_relocates_rule_host_and_named_resources() {
    let fixture = Fixture::new();
    let nested = fixture.root.join("Nested Folder");
    std::fs::create_dir(&nested).unwrap();
    let child = nested.join("Child.conf");
    let leaf = nested.join("Leaf.conf");
    let source = "[Proxy]\nOne = direct\n[Rule]\n#!include Nested Folder/Child.conf,Nested Folder/Child.conf #!MACOS-ONLY\nRULE-SET,Inline,One\nFINAL,One\n[Host]\n#!include Nested Folder/Child.conf\n[Ruleset Inline]\n#!include Nested Folder/Child.conf\n";
    let child_source = "[Rule]\n#!include Leaf.conf //!REQUIREMENT CORE_VERSION<0\nRULE-SET,rules.list,One #!IOS-ONLY # keep rule\n[Host]\nDOMAIN-SET:domains.list = server:127.0.0.1 # keep host\n[Ruleset Inline]\nRULE-SET,rules.list # keep member\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&child, child_source).unwrap();
    std::fs::write(&leaf, "[Rule]\nDOMAIN,leaf.example.test,One\n").unwrap();
    std::fs::write(nested.join("rules.list"), "DOMAIN,nested.example.test\n").unwrap();
    std::fs::write(nested.join("domains.list"), "nested.example.test\n").unwrap();
    std::fs::write(
        fixture.root.join("rules.list"),
        "DOMAIN,wrong.example.test\n",
    )
    .unwrap();
    std::fs::write(fixture.root.join("domains.list"), "wrong.example.test\n").unwrap();
    let original = profile::parse_file(&fixture.path, &ParseOptions::default()).unwrap();
    let rule_signature = |profile: &Profile| {
        let report = profile::expand_profile_rules(
            profile,
            &profile::ExpandOptions {
                base_dir: fixture.root.clone(),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == profile::Severity::Error)
        );
        report
            .rules
            .into_iter()
            .map(|entry| {
                (
                    entry.rule.rtype,
                    entry.rule.value,
                    entry.rule.policy,
                    entry.rule.flags,
                )
            })
            .collect::<Vec<_>>()
    };
    for (name, arg) in [("Rule", None), ("Host", None), ("Ruleset", Some("Inline"))] {
        let section = LinkedProfileSection {
            name: name.into(),
            arg: arg.map(str::to_string),
        };
        let prepared = prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            None,
        )
        .await
        .unwrap();
        let graph = prepared.graph();
        let copied = graph
            .new_documents
            .iter()
            .find(|document| document.origin == child)
            .unwrap();
        assert!(copied.source.contains(if name == "Host" {
            "Nested Folder/domains.list"
        } else {
            "Nested Folder/rules.list"
        }));
        assert!(copied.source.contains(if name == "Host" {
            "# keep host"
        } else if name == "Ruleset" {
            "# keep member"
        } else {
            "#!IOS-ONLY # keep rule"
        }));
        if name == "Rule" {
            assert!(copied.source.contains("//!REQUIREMENT CORE_VERSION<0"));
        }
        let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
        sources.extend(
            graph
                .new_documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone())),
        );
        let candidate = profile::parse_planned_profile(
            &fixture.path,
            &ParseOptions::default(),
            sources,
            HashMap::new(),
        )
        .unwrap();
        assert_eq!(rule_signature(&original), rule_signature(&candidate));
        if name == "Host" {
            let view =
                profile::profile_section_view_source(&candidate, "Host", None, None).unwrap();
            let entries = profile::host_profile_entries(&view).unwrap();
            let (_, reference) = profile::host_set_reference(&entries[0].definition.name).unwrap();
            assert_eq!(
                profile::resolve_ruleset_local_path(&fixture.root, Some(&copied.path), reference),
                nested.join("domains.list")
            );
        }
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .unwrap();
        assert!(
            graph
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        verify_cached_profile_section_graph(&prepared)
            .await
            .unwrap();
        if name == "Ruleset" {
            std::fs::write(
                nested.join("rules.list"),
                "DOMAIN,nested.example.test\n# changed resource\n",
            )
            .unwrap();
            assert!(
                verify_cached_profile_section_graph(&prepared)
                    .await
                    .is_err()
            );
        }
    }
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
}
