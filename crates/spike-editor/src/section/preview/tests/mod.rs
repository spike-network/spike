use super::core::*;
use super::documents::validate_cached_document_edit_with_guard;
use super::rename::rename_path;
use crate::profile::ParseOptions;
use crate::runtime::provider::{cache_generation::CacheRead, remote_cache};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
mod keystore_and_rename;
mod rule_and_tunnel;
mod validation_and_cache;

use super::*;

#[tokio::test]
async fn editor_keystore_selections_preserve_distinct_unicode_names_and_bind_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let source = "[Keystore]\n\u{c4}Key = type=p12,base64=bW9jaw==\n\u{e4}Key = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, source).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::keystore_profile_entries(source)
        .unwrap()
        .remove(0);
    let draft = EditorKeystoreDraft {
        expected_binding: sources.binding().into(),
        sources: Vec::new(),
        steps: vec![EditorKeystoreDraftStep::Rename {
            path: root.clone(),
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "Renamed".into(),
        }],
    };
    let values = vec![
        Some(" \u{c4}KEY ".into()),
        Some("\u{e4}Key".into()),
        Some("Unknown".into()),
        Some(String::new()),
        None,
    ];
    let resolved = sources
        .resolve_keystore_draft_selections(&draft, 0, values.clone())
        .await
        .unwrap();
    assert_eq!(
        resolved,
        vec![
            Some("Renamed".into()),
            values[1].clone(),
            values[2].clone(),
            values[3].clone(),
            None
        ]
    );
    assert_eq!(
        sources
            .resolve_keystore_draft_selections(&draft, 1, values.clone())
            .await
            .unwrap(),
        values
    );
    assert!(
        sources
            .resolve_keystore_draft_selections(&draft, 2, Vec::new())
            .await
            .is_err()
    );
    assert!(
        sources
            .resolve_keystore_draft_selections(&draft, 0, vec![None; 129])
            .await
            .is_err()
    );
    fs::write(&root, format!("{source}# external\n")).unwrap();
    assert!(
        sources
            .resolve_keystore_draft_selections(&draft, 0, Vec::new())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn editor_keystore_ordered_steps_compose_rename_update_and_node_insertion() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let text = "# keep\r\n[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n[MITM]\r\nca-keystore-name = CA\r\n[Rule]\r\nFINAL,DIRECT\r\n";
    fs::write(&root, text).unwrap();
    let root = root.canonicalize().unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let key = crate::profile::keystore_profile_entries(text)
        .unwrap()
        .remove(0);
    let material_update = || crate::profile::KeystoreProfileMutation::Update {
        line: key.line,
        expected_raw_line: key.raw_line.clone(),
        definition: crate::profile::parse_keystore_definition(
            "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
        )
        .unwrap(),
    };
    for legacy in [false, true] {
        let mut draft = EditorKeystoreDraft {
            expected_binding: sources.binding().into(),
            sources: if legacy {
                vec![EditorKeystoreDraftSource {
                    path: root.clone(),
                    original: text.into(),
                    mutations: vec![material_update()],
                }]
            } else {
                Vec::new()
            },
            steps: if legacy {
                Vec::new()
            } else {
                vec![EditorKeystoreDraftStep::Mutation {
                    path: root.clone(),
                    mutation: material_update(),
                }]
            },
        };
        let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
        let entry = crate::profile::keystore_profile_entries(
            &candidate
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
        )
        .unwrap()
        .remove(0);
        draft.steps.push(EditorKeystoreDraftStep::Rename {
            path: root.clone(),
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "NewCA".into(),
        });
        let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
        let entry = crate::profile::keystore_profile_entries(
            &candidate
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
        )
        .unwrap()
        .remove(0);
        assert_eq!(entry.name, "NewCA");
        draft.steps.push(EditorKeystoreDraftStep::Mutation {
            path: root.clone(),
            mutation: crate::profile::KeystoreProfileMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: crate::profile::parse_keystore_definition(
                    "type=p12,base64=bW9jay1maW5hbA==,password=mock-pass",
                )
                .unwrap(),
            },
        });
        let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
        let entry = crate::profile::keystore_profile_entries(
            &candidate
                .iter()
                .find(|document| document.path == root)
                .unwrap()
                .source,
        )
        .unwrap()
        .remove(0);
        draft.steps.push(EditorKeystoreDraftStep::Rename {
            path: root.clone(),
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "FinalCA".into(),
        });
        let preview = sources.preview_keystore_draft(Some(&draft)).await.unwrap();
        assert_eq!(
            preview["client_certificate_names"],
            serde_json::json!(["FinalCA"])
        );
        let mut definition = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        definition
            .parameters
            .push(("test-timeout".into(), "7".into()));
        let plan = sources
            .plan_proxy_keystore_edit(
                EditorProxySaveDraft::Proxy {
                    proxy_path: root.clone(),
                    mutation: ProxyDraftMutation::Add {
                        name: "Added".into(),
                        definition,
                    },
                },
                &draft,
                true,
            )
            .await
            .unwrap();
        let document = plan
            .documents
            .iter()
            .find(|document| document.path == root)
            .unwrap();
        assert_eq!(document.original, text);
        let proxies = crate::profile::proxy_profile_entries(&document.source).unwrap();
        assert_eq!(proxies.len(), 2);
        for proxy in &proxies {
            assert!(proxy.raw_line.contains("client-cert=FinalCA"));
        }
        assert!(
            proxies
                .iter()
                .find(|proxy| proxy.name == "Added")
                .unwrap()
                .raw_line
                .contains("test-timeout=7")
        );
        assert!(document.source.contains("ca-keystore-name = FinalCA\r\n"));
        assert!(document.source.contains("bW9jay1maW5hbA=="));
        assert!(document.source.starts_with("# keep\r\n"));
        verify_editor_proxy_keystore_edit(
            &plan,
            crate::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
    }
}

#[tokio::test]
async fn editor_keystore_ordered_rename_only_rejects_readonly_stale_and_oversized_steps() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/shared";
    let text = format!(
        "[Proxy]\n#!include {url}\n[Keystore]\nCA = type=p12,base64=bW9jaw==\nOther = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &text).unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Proxy]\nRemote = https,tls.example.test,443,client-cert=CA\n",
    );
    let remote_bytes = fs::read(&remote).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entries = crate::profile::keystore_profile_entries(&text).unwrap();
    let step = |entry: &crate::profile::KeystoreProfileEntry, name: &str| {
        EditorKeystoreDraftStep::Rename {
            path: root.clone(),
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: name.into(),
        }
    };
    let mut draft = EditorKeystoreDraft {
        expected_binding: sources.binding().into(),
        sources: Vec::new(),
        steps: vec![step(&entries[0], "NewCA")],
    };
    assert!(sources.keystore_draft_documents(&draft).await.is_err());
    draft.steps = vec![step(&entries[1], "NewOther")];
    assert_eq!(
        sources.preview_keystore_draft(Some(&draft)).await.unwrap()["client_certificate_names"],
        serde_json::json!(["CA", "NewOther"])
    );
    draft.steps.push(step(&entries[1], "Again"));
    assert!(sources.keystore_draft_documents(&draft).await.is_err());
    draft.steps = (0..257).map(|_| step(&entries[1], "Other")).collect();
    assert!(draft.validate_input().is_err());
    draft.steps = vec![step(&entries[1], "NewOther")];
    draft.expected_binding = "stale".into();
    assert!(sources.keystore_draft_documents(&draft).await.is_err());
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    assert_eq!(fs::read(&remote).unwrap(), remote_bytes);
}

#[tokio::test]
async fn editor_keystore_draft_rename_uses_staged_material_and_local_references() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let keys = fixture.0.join("Keys.dconf");
    let cache = fixture.0.join("cache");
    let root_text = "[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n[Keystore]\r\n#!include Keys.dconf\r\n[MITM]\r\nca-keystore-name = CA\r\n[Rule]\r\nFINAL,DIRECT\r\n";
    let key_text = "[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n";
    fs::write(&root, root_text).unwrap();
    fs::write(&keys, key_text).unwrap();
    let root = root.canonicalize().unwrap();
    let keys = keys.canonicalize().unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::keystore_profile_entries(key_text)
        .unwrap()
        .remove(0);
    let draft = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: keys.clone(),
            original: key_text.into(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: crate::profile::parse_keystore_definition(
                    "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
                )
                .unwrap(),
            }],
        }],
    };
    let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
    let key_candidate = candidate
        .iter()
        .find(|document| document.path == keys)
        .unwrap();
    let edited = crate::profile::keystore_profile_entries(&key_candidate.source)
        .unwrap()
        .remove(0);
    let plan = sources
        .plan_keystore_draft_rename(&draft, &keys, edited.line, &edited.raw_line, "NewCA")
        .await
        .unwrap();
    assert_eq!(plan.declarations_changed, 1);
    assert_eq!(plan.references_changed, 2);
    assert!(!plan.external_references);
    let updated_key = plan
        .documents
        .iter()
        .find(|document| document.path == keys)
        .unwrap();
    assert_eq!(updated_key.original, key_candidate.source);
    let renamed = crate::profile::keystore_profile_entries(&updated_key.source)
        .unwrap()
        .remove(0);
    assert_eq!(renamed.name, "NewCA");
    assert!(renamed.raw_line.contains("bW9jay1uZXc="));
    assert_eq!(
        renamed.raw_line.split_once('=').unwrap().1,
        edited.raw_line.split_once('=').unwrap().1
    );
    let updated_root = plan
        .documents
        .iter()
        .find(|document| document.path == root)
        .unwrap();
    assert!(updated_root.source.contains("client-cert=NewCA\r\n"));
    assert!(updated_root.source.contains("ca-keystore-name = NewCA\r\n"));
    assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
    assert_eq!(fs::read_to_string(&keys).unwrap(), key_text);
    assert!(
        sources
            .plan_keystore_draft_rename(&draft, &keys, edited.line, "stale", "NewCA")
            .await
            .is_err()
    );
    fs::write(&root, format!("{root_text}# external\r\n")).unwrap();
    assert!(
        sources
            .plan_keystore_draft_rename(&draft, &keys, edited.line, &edited.raw_line, "NewCA")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn editor_keystore_draft_rename_rejects_readonly_consumers_and_staged_collisions() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/shared";
    let text = format!(
        "[Proxy]\n#!include {url}\n[Keystore]\nCA = type=p12,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &text).unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Proxy]\nRemote = https,tls.example.test,443,client-cert=CA\n",
    );
    let root = root.canonicalize().unwrap();
    let original_remote = fs::read(&remote).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let draft = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: root.clone(),
            original: text.clone(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                name: "Other".into(),
                definition: crate::profile::parse_keystore_definition(
                    "type=p12,base64=bW9jay1uZXc=",
                )
                .unwrap(),
            }],
        }],
    };
    let candidate = sources.keystore_draft_documents(&draft).await.unwrap();
    let document = candidate
        .iter()
        .find(|document| document.path == root)
        .unwrap();
    let entries = crate::profile::keystore_profile_entries(&document.source).unwrap();
    let ca = entries.iter().find(|entry| entry.name == "CA").unwrap();
    for name in ["NewCA", "Other"] {
        let error = sources
            .plan_keystore_draft_rename(&draft, &root, ca.line, &ca.raw_line, name)
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "Keystore draft rename is unavailable; check editable sources, name conflicts and read-only references; reload"
        );
    }
    let other = entries.iter().find(|entry| entry.name == "Other").unwrap();
    let plan = sources
        .plan_keystore_draft_rename(&draft, &root, other.line, &other.raw_line, "NewOther")
        .await
        .unwrap();
    assert!(plan.external_references);
    assert_eq!(plan.declarations_changed, 1);
    assert_eq!(plan.references_changed, 0);
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    assert_eq!(fs::read(&remote).unwrap(), original_remote);
}

#[cfg(unix)]
#[tokio::test]
async fn editor_combined_save_plans_shared_keystore_and_guards_publication_and_restore() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/shared";
    let text = format!(
        "# keep\r\n[Proxy]\r\nLocal = https,tls.example.test,443,client-cert=CA\r\n#!include {url}\r\n[Keystore]\r\nCA = type=p12,base64=bW9jaw==,password=mock-pass\r\n[Rule]\r\nFINAL,DIRECT\r\n"
    );
    fs::write(&root, &text).unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Proxy]\nRemote = https,remote.example.test,443,client-cert=CA\n",
    );
    let remote_original = fs::read(&remote).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(&text)
        .unwrap()
        .remove(0);
    let request = || EditorProxySaveDraft::Proxy {
        proxy_path: root.clone(),
        mutation: ProxyDraftMutation::Update {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            definition: entry.definition.clone().unwrap(),
        },
    };
    let key = crate::profile::keystore_profile_entries(&text)
        .unwrap()
        .remove(0);
    let draft = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: root.clone(),
            original: text.clone(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                line: key.line,
                expected_raw_line: key.raw_line.clone(),
                definition: crate::profile::parse_keystore_definition(
                    "type=p12,base64=bW9jay1uZXc=,password=mock-pass",
                )
                .unwrap(),
            }],
        }],
    };
    let preview = sources
        .plan_proxy_keystore_edit(request(), &draft, false)
        .await
        .unwrap();
    assert_eq!(preview.shared_references.len(), 1);
    assert_eq!(preview.shared_references[0].owner_name, "Remote");
    assert!(
        verify_editor_proxy_keystore_edit(&preview, ProfileSourceEditPhase::Original, false)
            .await
            .is_err()
    );
    let plan = sources
        .plan_proxy_keystore_edit(request(), &draft, true)
        .await
        .unwrap();
    verify_editor_proxy_keystore_edit(&plan, ProfileSourceEditPhase::Original, false)
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    let mut invalid = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: root.clone(),
            original: text.clone(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Delete {
                line: key.line,
                expected_raw_line: key.raw_line,
            }],
        }],
    };
    assert!(
        sources
            .plan_proxy_keystore_edit(request(), &invalid, true)
            .await
            .is_err()
    );
    invalid.expected_binding = "stale".into();
    assert!(
        sources
            .plan_proxy_keystore_edit(request(), &invalid, true)
            .await
            .is_err()
    );
    let mut published = Vec::new();
    for document in plan
        .documents
        .iter()
        .filter(|document| document.original != document.source)
    {
        let stage = document.path.with_extension("published.tmp");
        fs::write(&stage, &document.source).unwrap();
        fs::rename(&stage, &document.path).unwrap();
        published.push(PublishedProfileSource {
            path: document.path.clone(),
            identity: crate::file::management::fingerprint(&document.path, None)
                .unwrap()
                .identity
                .unwrap(),
        });
    }
    verify_editor_proxy_keystore_edit(&plan, ProfileSourceEditPhase::Published(&published), false)
        .await
        .unwrap();
    let mut restored = Vec::new();
    for document in plan
        .documents
        .iter()
        .filter(|document| document.original != document.source)
    {
        let stage = document.path.with_extension("restored.tmp");
        fs::write(&stage, &document.original).unwrap();
        fs::rename(&stage, &document.path).unwrap();
        restored.push(PublishedProfileSource {
            path: document.path.clone(),
            identity: crate::file::management::fingerprint(&document.path, None)
                .unwrap()
                .identity
                .unwrap(),
        });
    }
    let recovery = verify_editor_proxy_keystore_edit(
        &plan,
        ProfileSourceEditPhase::Restored(&restored),
        false,
    )
    .await
    .unwrap();
    let fresh = EditorTestSources::load(&root, &cache, None, recovery["binding"].as_str())
        .await
        .unwrap();
    let mut retry = draft;
    retry.expected_binding = fresh.binding().into();
    let retry_plan = fresh
        .plan_proxy_keystore_edit(request(), &retry, true)
        .await
        .unwrap();
    verify_editor_proxy_keystore_edit(&retry_plan, ProfileSourceEditPhase::Original, false)
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    assert_eq!(fs::read(&remote).unwrap(), remote_original);
}

#[tokio::test]
async fn editor_combined_save_add_copy_and_new_section_preserve_shared_scope_and_eof() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let text = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\n[Keystore]\nKey = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(text)
        .unwrap()
        .remove(0);
    let key = crate::profile::keystore_profile_entries(text)
        .unwrap()
        .remove(0);
    let draft = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: root.clone(),
            original: text.into(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                line: key.line,
                expected_raw_line: key.raw_line,
                definition: crate::profile::parse_keystore_definition(
                    "type=openssh-private-key,base64=bW9jay1uZXc=",
                )
                .unwrap(),
            }],
        }],
    };
    for mutation in [
        ProxyDraftMutation::Add {
            name: "Added".into(),
            definition: entry.definition.clone().unwrap(),
        },
        ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "Copied".into(),
            definition: entry.definition.unwrap(),
        },
    ] {
        let node = || EditorProxySaveDraft::Proxy {
            proxy_path: root.clone(),
            mutation: mutation.clone(),
        };
        let preview = sources
            .plan_proxy_keystore_edit(node(), &draft, false)
            .await
            .unwrap();
        assert_eq!(preview.shared_references.len(), 1);
        assert_eq!(preview.shared_references[0].owner_name, "Local");
        assert!(
            verify_editor_proxy_keystore_edit(
                &preview,
                crate::profile_source_edit::ProfileSourceEditPhase::Original,
                false
            )
            .await
            .is_err()
        );
        let plan = sources
            .plan_proxy_keystore_edit(node(), &draft, true)
            .await
            .unwrap();
        verify_editor_proxy_keystore_edit(
            &plan,
            crate::profile_source_edit::ProfileSourceEditPhase::Original,
            false,
        )
        .await
        .unwrap();
    }
    let eof = "# keep\r\n[Keystore]\r\nKey = type=openssh-private-key,base64=bW9jaw==";
    fs::write(&root, eof).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let key = crate::profile::keystore_profile_entries(eof)
        .unwrap()
        .remove(0);
    let draft = EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: root.clone(),
            original: eof.into(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                line: key.line,
                expected_raw_line: key.raw_line,
                definition: crate::profile::parse_keystore_definition(
                    "type=openssh-private-key,base64=bW9jay1uZXc=",
                )
                .unwrap(),
            }],
        }],
    };
    let node = EditorProxySaveDraft::Proxy {
        proxy_path: root.clone(),
        mutation: ProxyDraftMutation::Add {
            name: "Added".into(),
            definition: crate::profile::parse_proxy_definition("reject").unwrap(),
        },
    };
    let plan = sources
        .plan_proxy_keystore_edit(node, &draft, false)
        .await
        .unwrap();
    assert!(plan.documents[0].source.contains("[Proxy]"));
    assert!(plan.documents[0].source.contains("bW9jay1uZXc="));
    assert!(
        plan.documents[0]
            .source
            .starts_with("# keep\r\n[Keystore]\r\n")
    );
    verify_editor_proxy_keystore_edit(
        &plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
        false,
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), eof);
}

#[tokio::test]
async fn tailscale_identity_save_candidate_preserves_joint_source_guards() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
    for (with_keystore, independent_copy) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let text = "[Proxy]\nLocal = tailscale,section-name=mock-tunnel\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[Tailscale mock-tunnel]\ninteractive-login=true\ncontrol-url=https://control.example.test\nhostname=mock-before\n[Rule]\nFINAL,DIRECT\n";
        fs::write(&root, text).unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let original_definition = entry.definition.unwrap();
        let definition = if independent_copy {
            prepare_copied_named_tunnel_proxy(
                &root,
                &root,
                &cache,
                None,
                original_definition.clone(),
            )
            .await
            .unwrap()
            .draft
            .definition
        } else {
            original_definition
        };
        let context = read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            None,
            &definition,
            Some(sources.binding()),
        )
        .await
        .unwrap();
        let node = || EditorProxySaveDraft::NamedTunnel {
            original_name: independent_copy.then(|| "mock-tunnel".into()),
            draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft {
                profile_path: root.clone(),
                proxy_path: root.clone(),
                installed_dir: None,
                expected_binding: context.sources.binding.clone(),
                mutation: if independent_copy {
                    ProxyDraftMutation::Duplicate {
                        line: entry.line,
                        expected_raw_line: entry.raw_line.clone(),
                        name: "Independent".into(),
                        definition: definition.clone(),
                    }
                } else {
                    ProxyDraftMutation::Update {
                        line: entry.line,
                        expected_raw_line: entry.raw_line.clone(),
                        definition: definition.clone(),
                    }
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: context.sources.tunnel_sources[0].path.clone(),
                    section: "Tailscale".into(),
                    name: context.sources.name.clone(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "hostname".into(),
                        expected_value: "mock-before".into(),
                        value: Some("mock-after".into()),
                    }],
                    declarations: vec![],
                    blocks: vec![],
                }],
                acknowledge_shared_references: false,
            },
        };
        let keystore = with_keystore.then(|| keystore_test_draft(sources.binding(), &root, text));
        let (plan, candidate) = sources
            .plan_tailscale_identity_save(node(), keystore.as_ref(), false)
            .await
            .unwrap();
        crate::runtime::outbound::tailscale::config_from_profile(
            &candidate.profile,
            &context.sources.name,
        )
        .unwrap();
        let selected = candidate
            .profile
            .sections_named("Tailscale")
            .find(|section| section.arg.as_deref() == Some(context.sources.name.as_str()))
            .unwrap();
        assert!(selected.entries.iter().any(|entry| matches!(entry,
            crate::profile::Entry::KeyValue { key, value, .. } if key == "hostname" && value == "mock-after")));
        assert_eq!(
            plan.sections[0].arg.as_deref(),
            Some(context.sources.name.as_str())
        );
        if independent_copy {
            assert_ne!(context.sources.name, "mock-tunnel");
            let original = candidate
                .profile
                .sections_named("Tailscale")
                .find(|section| section.arg.as_deref() == Some("mock-tunnel"))
                .unwrap();
            assert!(original.entries.iter().any(|entry| matches!(entry,
                crate::profile::Entry::KeyValue { key, value, .. } if key == "hostname" && value == "mock-before")));
            assert!(
                plan.documents
                    .iter()
                    .any(|document| document.source.contains("Independent = tailscale"))
            );
        }
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        assert_eq!(
            plan.documents
                .iter()
                .any(|doc| doc.source.contains("DraftKey = ")),
            with_keystore
        );
        let empty = EditorKeystoreDraft {
            expected_binding: sources.binding().into(),
            sources: vec![],
            steps: vec![],
        };
        assert!(
            sources
                .plan_tailscale_identity_save(node(), Some(&empty), false)
                .await
                .is_err()
        );
        let unrelated = fixture.0.join("Other.conf");
        fs::write(&unrelated, text).unwrap();
        let mut wrong_root = node();
        if let EditorProxySaveDraft::NamedTunnel { draft, .. } = &mut wrong_root {
            draft.profile_path = unrelated;
        }
        assert!(
            sources
                .plan_tailscale_identity_save(wrong_root, keystore.as_ref(), false)
                .await
                .is_err()
        );
        for restored in [false, true] {
            let mut identities = Vec::new();
            for doc in plan
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
            {
                let stage = doc.path.with_extension("stage");
                fs::write(&stage, if restored { &doc.original } else { &doc.source }).unwrap();
                fs::rename(&stage, &doc.path).unwrap();
                identities.push(PublishedProfileSource {
                    path: doc.path.clone(),
                    identity: crate::file::management::fingerprint(&doc.path, None)
                        .unwrap()
                        .identity
                        .unwrap(),
                });
            }
            let phase = if restored {
                ProfileSourceEditPhase::Restored(&identities)
            } else {
                ProfileSourceEditPhase::Published(&identities)
            };
            verify_editor_proxy_keystore_edit(&plan, phase, false)
                .await
                .unwrap();
            fs::write(&root, "# external modification\n").unwrap();
            let phase = if restored {
                ProfileSourceEditPhase::Restored(&identities)
            } else {
                ProfileSourceEditPhase::Published(&identities)
            };
            assert!(
                verify_editor_proxy_keystore_edit(&plan, phase, false)
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn editor_combined_save_preserves_named_tunnel_guards_and_managed_node_ownership() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let key = "01".repeat(32);
    let text = format!(
        "[Proxy]\nLocal = wireguard,section-name=mock-tunnel\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[WireGuard mock-tunnel]\nprivate-key={key}\nself-ip=192.0.2.2\nmtu=1280\npeer=(public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(&text)
        .unwrap()
        .remove(0);
    let definition = entry.definition.unwrap();
    let context = read_cached_named_tunnel_proxy_sources(
        &root,
        &root,
        &cache,
        None,
        &definition,
        Some(sources.binding()),
    )
    .await
    .unwrap();
    let draft = EditorProxySaveDraft::NamedTunnel {
        original_name: None,
        draft: crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: context.sources.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: context.sources.tunnel_sources[0].path.clone(),
                section: "WireGuard".into(),
                name: "mock-tunnel".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
                blocks: vec![],
            }],
            acknowledge_shared_references: false,
        },
    };
    let plan = sources
        .plan_proxy_keystore_edit(
            draft,
            &keystore_test_draft(sources.binding(), &root, &text),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        plan.sections,
        vec![crate::profile::LinkedProfileSection {
            name: "WireGuard".into(),
            arg: Some("mock-tunnel".into())
        }]
    );
    assert!(
        plan.documents
            .iter()
            .any(|document| document.source.contains("mtu=1300")
                && document.source.contains("DraftKey = "))
    );
    verify_editor_proxy_keystore_edit(
        &plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
        false,
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    let child = fixture.0.join("Managed.conf");
    let child_text = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\nManaged = ssh,ssh.example.test,22,username=mock-user\n";
    fs::write(&child, child_text).unwrap();
    let local_text = "[Proxy]\n#!include Managed.conf\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, local_text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(child_text)
        .unwrap()
        .remove(0);
    let draft = EditorProxySaveDraft::Proxy {
        proxy_path: child.clone(),
        mutation: ProxyDraftMutation::Update {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            definition: entry.definition.unwrap(),
        },
    };
    assert!(
        sources
            .plan_proxy_keystore_edit(
                draft,
                &keystore_test_draft(sources.binding(), &root, local_text),
                true
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&child).unwrap(), child_text);
}

#[tokio::test]
async fn editor_combined_save_can_replace_only_node_reference_and_rejects_unrelated_selection() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let text = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Old\n[Keystore]\nOld = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(text)
        .unwrap()
        .remove(0);
    let mut definition = entry.definition.unwrap();
    definition
        .parameters
        .iter_mut()
        .find(|(key, _)| key == "private-key")
        .unwrap()
        .1 = "DraftKey".into();
    let request = || EditorProxySaveDraft::Proxy {
        proxy_path: root.clone(),
        mutation: ProxyDraftMutation::Update {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            definition: definition.clone(),
        },
    };
    let old = crate::profile::keystore_profile_entries(text)
        .unwrap()
        .remove(0);
    let mut draft = keystore_test_draft(sources.binding(), &root, text);
    draft.sources[0].mutations.insert(
        0,
        crate::profile::KeystoreProfileMutation::Delete {
            line: old.line,
            expected_raw_line: old.raw_line,
        },
    );
    let plan = sources
        .plan_proxy_keystore_edit(request(), &draft, false)
        .await
        .unwrap();
    assert!(plan.shared_references.is_empty());
    assert!(
        plan.documents
            .iter()
            .any(|document| document.source.contains("private-key=DraftKey")
                || document.source.contains("private-key = DraftKey"))
    );
    assert!(!plan.documents[0].source.contains("Old = "));
    verify_editor_proxy_keystore_edit(
        &plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Original,
        false,
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), text);
    let unrelated = fixture.0.join("Unrelated.conf");
    fs::write(&unrelated, text).unwrap();
    let unrelated_request = EditorProxySaveDraft::Proxy {
        proxy_path: unrelated,
        mutation: ProxyDraftMutation::Add {
            name: "New".into(),
            definition: definition.clone(),
        },
    };
    assert!(
        sources
            .plan_proxy_keystore_edit(unrelated_request, &draft, true)
            .await
            .is_err()
    );
    #[cfg(unix)]
    {
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let mut node = request();
        if let EditorProxySaveDraft::Proxy { proxy_path, .. } = &mut node {
            *proxy_path = alias;
        }
        assert!(
            sources
                .plan_proxy_keystore_edit(node, &draft, true)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn editor_combined_save_rejects_module_also_exposed_by_include() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let module = fixture.0.join("Mock.sgmodule");
    let cache = fixture.0.join("cache");
    let text = "[General]\nloglevel = notify\n";
    fs::write(&module, text).unwrap();
    let root_text =
        "[Proxy]\n#!include Mock.sgmodule\n[Module]\nMock = Mock.sgmodule\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, root_text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries("[Proxy]\nLocal = direct\n")
        .unwrap()
        .remove(0);
    let draft = keystore_test_draft(sources.binding(), &root, root_text);
    let error = sources
        .plan_proxy_keystore_edit(
            EditorProxySaveDraft::Proxy {
                proxy_path: module.clone(),
                mutation: ProxyDraftMutation::Add {
                    name: "Local".into(),
                    definition: entry.definition.unwrap(),
                },
            },
            &draft,
            true,
        )
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("module source is read-only"));
    assert_eq!(fs::read_to_string(&module).unwrap(), text);
    assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
}

fn keystore_test_draft(binding: &str, path: &Path, original: &str) -> EditorKeystoreDraft {
    EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: binding.into(),
        sources: vec![EditorKeystoreDraftSource {
            path: path.to_path_buf(),
            original: original.into(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                name: "DraftKey".into(),
                definition: crate::profile::parse_keystore_definition(
                    "type=openssh-private-key,base64=bW9jay1rZXk=",
                )
                .unwrap(),
            }],
        }],
    }
}

#[tokio::test]
async fn editor_keystore_draft_preserves_bound_remote_modules_and_physical_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let keys = fixture.0.join("Keys.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    let url = "https://profiles.example.test/nodes";
    let root_text = format!(
        "[Keystore]\n#!include Keys.conf\n[Proxy]\n#!include {url}\n[Rule]\nFINAL,DIRECT\n"
    );
    let key_text = "# keep annotation\r\n[Keystore]\r\nSavedKey = type=openssh-private-key,base64=bW9jay1vbGQ=\r\n[Host]\r\nmock.example.test = 127.0.0.1\r\n";
    fs::write(&root, &root_text).unwrap();
    fs::write(&keys, key_text).unwrap();
    let remote = fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
    let remote_text = fs::read(&remote).unwrap();
    crate::runtime::modules::ModuleCatalog::at(&modules)
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = verbose\n",
        )
        .unwrap();
    let sources = EditorTestSources::load(&root, &cache, Some(&modules), None)
        .await
        .unwrap();
    let original_profile = serde_json::to_value(sources.profile()).unwrap();
    let draft = keystore_test_draft(sources.binding(), &keys, key_text);
    let candidate = sources.keystore_draft_namespace(&draft).await.unwrap();
    let documents = sources.keystore_draft_documents(&draft).await.unwrap();
    let changed: Vec<_> = documents
        .iter()
        .filter(|document| document.original != document.source)
        .collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].path, keys.canonicalize().unwrap());
    assert_eq!(changed[0].original, key_text);
    assert!(changed[0].source.contains("DraftKey = "));
    assert!(changed[0].source.contains("# keep annotation\r\n"));
    assert!(documents.iter().any(|document| {
        document.path == root.canonicalize().unwrap()
            && document.original == root_text
            && document.source == root_text
    }));
    // Compare every non-Keystore section exactly, including merged modules.
    let candidate_sections: Vec<_> = candidate
        .profile
        .sections
        .iter()
        .filter(|section| section.name != "Keystore")
        .collect();
    let original_sections: Vec<_> = sources
        .profile()
        .sections
        .iter()
        .filter(|section| section.name != "Keystore")
        .collect();
    assert_eq!(
        serde_json::to_value(candidate_sections).unwrap(),
        serde_json::to_value(original_sections).unwrap()
    );
    let draft_keys = candidate
        .profile
        .sections_named("Keystore")
        .flat_map(|section| &section.entries)
        .filter(
            |entry| matches!(entry, crate::profile::Entry::Named {name, ..} if name == "DraftKey"),
        )
        .count();
    assert_eq!(draft_keys, 1);
    assert_eq!(
        serde_json::to_value(sources.profile()).unwrap(),
        original_profile
    );
    assert!(candidate.remote_documents == sources.loaded().remote_documents);
    assert_eq!(fs::read_to_string(&keys).unwrap(), key_text);
    assert_eq!(fs::read_to_string(&root).unwrap(), root_text);
    assert_eq!(fs::read(&remote).unwrap(), remote_text);
    sources.verify().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_keystore_documents_support_guarded_publication_and_restore() {
    use crate::profile_source_edit::{
        ProfileSourceEditPhase, ProfileSourceTarget, PublishedProfileSource,
        verify_profile_source_edit,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let keys = fixture.0.join("Keys.conf");
    let original = "# keep\r\n[Keystore]\r\nSaved = type=openssh-private-key,base64=bW9jaw==\r\n";
    fs::write(
        &root,
        "[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(&keys, original).unwrap();
    let sources = EditorTestSources::load(&root, &fixture.0.join("cache"), None, None)
        .await
        .unwrap();
    let documents = sources
        .keystore_draft_documents(&keystore_test_draft(sources.binding(), &keys, original))
        .await
        .unwrap();
    let fingerprints: Vec<_> = documents
        .iter()
        .map(|document| {
            crate::file::management::fingerprint(&document.path, Some(document.original.as_bytes()))
                .unwrap()
        })
        .collect();
    let targets: Vec<_> = documents
        .iter()
        .map(|document| ProfileSourceTarget {
            path: document.path.clone(),
            target: document.path.clone(),
        })
        .collect();
    verify_profile_source_edit(
        &documents,
        &fingerprints,
        &targets,
        ProfileSourceEditPhase::Original,
    )
    .unwrap();
    let changed = documents
        .iter()
        .find(|document| document.original != document.source)
        .unwrap();
    let temporary = fixture.0.join("publication.tmp");
    fs::write(&temporary, &changed.source).unwrap();
    fs::rename(&temporary, &changed.path).unwrap();
    let published = [PublishedProfileSource {
        path: changed.path.clone(),
        identity: crate::file::management::fingerprint(&changed.path, None)
            .unwrap()
            .identity
            .unwrap(),
    }];
    verify_profile_source_edit(
        &documents,
        &fingerprints,
        &targets,
        ProfileSourceEditPhase::Published(&published),
    )
    .unwrap();
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original
        )
        .is_err()
    );
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Restored(&published)
        )
        .is_err()
    );
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Published(&[])
        )
        .is_err()
    );
    let extra = [PublishedProfileSource {
        path: root.canonicalize().unwrap(),
        identity: fingerprints
            .iter()
            .find(|file| file.path == root.canonicalize().unwrap())
            .unwrap()
            .identity
            .unwrap(),
    }];
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Published(&extra)
        )
        .is_err()
    );
    // Keep the published inode alive so restoration must receive a new one.
    fs::rename(&changed.path, fixture.0.join("published.tmp")).unwrap();
    fs::write(&temporary, &changed.original).unwrap();
    fs::rename(&temporary, &changed.path).unwrap();
    let restored = [PublishedProfileSource {
        path: changed.path.clone(),
        identity: crate::file::management::fingerprint(&changed.path, None)
            .unwrap()
            .identity
            .unwrap(),
    }];
    assert_ne!(restored[0].identity, published[0].identity);
    verify_profile_source_edit(
        &documents,
        &fingerprints,
        &targets,
        ProfileSourceEditPhase::Restored(&restored),
    )
    .unwrap();
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Restored(&published)
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&keys).unwrap(), original);
}

fn rename_request(path: &Path, source_path: &Path) -> CachedEntryRenameRequest {
    CachedEntryRenameRequest {
        path: path.into(),
        source_path: source_path.into(),
        line: 2,
        expected_raw_line: "Old = direct # keep\r\n".into(),
        name: "New".into(),
        keystore: false,
        expected_binding: None,
    }
}

fn delete_request(path: &Path, source_path: &Path) -> CachedEntryDeleteRequest {
    CachedEntryDeleteRequest {
        path: path.into(),
        source_path: source_path.into(),
        line: 2,
        expected_raw_line: "Old = direct # keep\r\n".into(),
        expected_binding: None,
    }
}

fn apply_cached_rename(plan: &CachedProfileRenamePlan) -> BTreeMap<PathBuf, Option<[u64; 2]>> {
    for (index, document) in plan.plan.documents.iter().enumerate() {
        if document.original != document.source {
            let temporary = document
                .fingerprint
                .path
                .with_extension(format!("rename-{index}"));
            fs::write(&temporary, &document.source).unwrap();
            fs::rename(temporary, &document.fingerprint.path).unwrap();
        }
    }
    fs::rename(&plan.plan.path, &plan.plan.destination).unwrap();
    plan.plan
        .documents
        .iter()
        .map(|document| {
            let path = rename_path(&document.fingerprint.path, &plan.plan);
            let identity = crate::file::management::fingerprint(&path, None)
                .unwrap()
                .identity;
            (path, identity)
        })
        .collect()
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-cached-editor-{:032x}",
            rand::random::<u128>()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn cache(&self, root: &Path, url: &str, text: &str) -> PathBuf {
        fs::create_dir_all(root.join("include")).unwrap();
        let path = remote_cache::cache_file(root, "include", url);
        fs::write(&path, text).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn keystore_preview_lists_wireguard_private_keys_separately() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let key = "01".repeat(32);
    let text = format!(
        "[Keystore]\nCA = type=p12,base64=bW9jaw==\nShell = type=openssh-private-key,base64=bW9jaw==\nTunnel = type=wireguard-private-key,base64={key}\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let preview = sources.preview_keystore_draft(None).await.unwrap();
    assert_eq!(
        preview["client_certificate_names"],
        serde_json::json!(["CA"])
    );
    assert_eq!(preview["private_key_names"], serde_json::json!(["Shell"]));
    assert_eq!(
        preview["wireguard_private_key_names"],
        serde_json::json!(["Tunnel"])
    );
    assert!(!preview.to_string().contains(&key));
}
