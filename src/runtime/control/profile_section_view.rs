use super::ControlPlane;
use crate::profile::{Profile, profile_section_view_source};
use crate::runtime::provider::remote_include::RemoteProfileDocuments;
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

impl ControlPlane {
    pub async fn read_profile_local_rule_resource(
        &self,
        expected_profile: &Path,
        expected_revision: u64,
        expected_binding: Option<&str>,
        request: &crate::runtime::LocalRuleResourceSnapshotRequest,
    ) -> Result<crate::runtime::LocalRuleResourceSnapshotDocument> {
        use crate::runtime::domain_set_editor::{
            bound_local_remote_reference, follow_snapshot_rule_resource,
        };
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        let expected_profile = expected_profile.canonicalize()?;
        ensure!(
            self.active_profile_path().canonicalize()? == expected_profile
                && snapshot.profile_path.canonicalize()? == expected_profile
                && request.navigation.declaration.path.canonicalize()? == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            snapshot.revision == expected_revision,
            "Loaded configuration changed; reload the sources"
        );
        let mut navigation = request.navigation.clone();
        navigation.declaration.installed_dir = Some(self.directories.state_dir.join("modules"));
        let request = crate::runtime::LocalRuleResourceSnapshotRequest {
            navigation,
            selections: request.selections.clone(),
        };
        let local = bound_local_remote_reference(&request)?;
        let mut digest = Sha256::new();
        digest.update(local.binding.as_bytes());
        digest.update(expected_profile.as_os_str().as_encoded_bytes());
        digest.update(snapshot.revision.to_le_bytes());
        let binding = hex::encode(digest.finalize());
        ensure!(
            expected_binding.is_none_or(|expected| expected == binding),
            "parent rule resource changed; reopen the editor"
        );
        let document = follow_snapshot_rule_resource(
            &snapshot.profile,
            &local.view,
            local.reference,
            Some(&binding),
            |value| {
                std::future::ready(
                    snapshot
                        .remote_rule_documents
                        .as_ref()
                        .ok_or_else(|| anyhow!("Rule resource preview exceeds the size limit"))
                        .and_then(|documents| {
                            documents.get(&value).cloned().ok_or_else(|| {
                                anyhow!("Remote rule resource is unavailable; reload the sources")
                            })
                        }),
                )
            },
        )
        .await?;
        ensure!(
            request.navigation.declaration.path.canonicalize()? == expected_profile
                && bound_local_remote_reference(&request)?.binding == local.binding,
            "parent rule resource changed; reopen the editor"
        );
        Ok(crate::runtime::LocalRuleResourceSnapshotDocument {
            document,
            binding,
            local_selections: local.local_selections,
        })
    }

    pub async fn read_profile_rule_resource(
        &self,
        expected_profile: &Path,
        expected_revision: u64,
        request: &crate::runtime::RuleResourceViewRequest,
    ) -> Result<crate::runtime::RuleResourceDocument> {
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        ensure!(
            request.source_path.is_none(),
            "Loaded rule resources require a snapshot source selection"
        );
        ensure!(
            self.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            snapshot.revision == expected_revision,
            "Loaded configuration changed; reload the sources"
        );
        crate::runtime::domain_set_editor::read_snapshot_rule_resource(
            &snapshot.profile,
            request,
            |value| {
                let documents = snapshot
                    .remote_rule_documents
                    .as_ref()
                    .ok_or_else(|| anyhow!("Rule resource preview exceeds the size limit"));
                std::future::ready(documents.and_then(|documents| {
                    documents.get(&value).cloned().ok_or_else(|| {
                        anyhow!("Remote rule resource is unavailable; reload the sources")
                    })
                }))
            },
        )
        .await
    }

    pub async fn read_cached_profile_rule_resource(
        &self,
        profile_path: &Path,
        expected_binding: &str,
        request: &crate::runtime::RuleResourceViewRequest,
    ) -> Result<crate::runtime::RuleResourceDocument> {
        crate::runtime::profile_section_preview::read_cached_rule_resource(
            profile_path,
            &self.directories.cache_dir,
            Some(&self.directories.state_dir.join("modules")),
            expected_binding,
            request,
        )
        .await
    }
    /// Read names from the loaded snapshot, never from mutable source files.
    pub async fn read_profile_named_section_names(
        &self,
        expected_profile: &Path,
        expected_revision: Option<u64>,
        section: &str,
    ) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        ensure!(
            self.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            expected_revision.is_none_or(|revision| revision == snapshot.revision),
            "Loaded configuration changed; reload the sources"
        );
        Ok(
            json!({ "kind": "loaded", "profile_path": snapshot.profile_path,
            "revision": snapshot.revision, "binding": null, "section": section,
            "names": crate::profile::profile_named_section_names(&snapshot.profile, section).map_err(anyhow::Error::msg)? }),
        )
    }

    pub async fn read_cached_profile_named_section_names(
        &self,
        profile_path: &Path,
        section: &str,
        expected_binding: Option<&str>,
    ) -> Result<Value> {
        crate::runtime::profile_section_preview::read_cached_named_section_names(
            profile_path,
            &self.directories.cache_dir,
            Some(&self.directories.state_dir.join("modules")),
            section,
            expected_binding,
        )
        .await
    }

    pub async fn read_profile_source_document(
        &self,
        expected_profile: &Path,
        expected_revision: u64,
        section: &str,
        arg: Option<&str>,
        source_id: &str,
    ) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        ensure!(
            self.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            snapshot.revision == expected_revision,
            "Loaded configuration changed; reload the sources"
        );
        source_document_view(
            &snapshot.profile,
            &snapshot.profile_path,
            Some(snapshot.revision),
            &snapshot.remote_profile_documents,
            section,
            arg,
            source_id,
        )
    }

    pub async fn read_cached_profile_source_document(
        &self,
        profile_path: &Path,
        section: &str,
        arg: Option<&str>,
        source_id: &str,
        expected_binding: &str,
    ) -> Result<Value> {
        crate::runtime::profile_section_preview::read_cached_source_document(
            profile_path,
            &self.directories.cache_dir,
            Some(&self.directories.state_dir.join("modules")),
            section,
            arg,
            source_id,
            expected_binding,
        )
        .await
    }
    pub async fn read_cached_profile_section_view(
        &self,
        profile_path: &Path,
        section: &str,
        arg: Option<&str>,
        expected_binding: Option<&str>,
    ) -> Result<Value> {
        crate::runtime::profile_section_preview::read_cached_section_view(
            profile_path,
            &self.directories.cache_dir,
            Some(&self.directories.state_dir.join("modules")),
            section,
            arg,
            expected_binding,
        )
        .await
    }

    /// Private embedded editor read. The immutable, loaded profile is the only
    /// source; this command never fetches resources or opens cache files.
    pub async fn read_profile_section_view(
        &self,
        expected_profile: &Path,
        expected_revision: Option<u64>,
        section: &str,
        arg: Option<&str>,
    ) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        ensure!(
            self.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            expected_revision.is_none_or(|revision| revision == snapshot.revision),
            "Loaded configuration changed; reload the sources"
        );
        loaded_section_view(
            &snapshot.profile,
            &snapshot.profile_path,
            snapshot.revision,
            section,
            arg,
            &snapshot.remote_profile_documents,
        )
    }
}

pub(crate) fn loaded_section_view(
    profile: &Profile,
    path: &Path,
    revision: u64,
    section: &str,
    arg: Option<&str>,
    documents: &RemoteProfileDocuments,
) -> Result<Value> {
    let source =
        profile_section_view_source(profile, section, arg, None).map_err(|error| anyhow!(error))?;
    let mut origins = Vec::<PathBuf>::new();
    let mut seen = BTreeSet::new();
    for origin in &profile.expanded_includes {
        if documents
            .get(origin.to_string_lossy().as_ref())
            .is_some_and(|document| document.contains_section(section, arg))
            && seen.insert(origin.clone())
        {
            ensure!(
                origins.len() < 128,
                "Loaded section exceeds the remote source limit"
            );
            origins.push(origin.clone());
        }
    }
    for block in profile
        .sections_named(section)
        .filter(|block| block.arg.as_deref() == arg)
    {
        for entry in &block.entries {
            if let Some(origin) = entry.file().filter(|path| {
                crate::runtime::provider::remote_cache::looks_like_url(&path.to_string_lossy())
            }) && seen.insert(origin.clone())
            {
                ensure!(
                    origins.len() < 128,
                    "Loaded section exceeds the remote source limit"
                );
                origins.push(origin.clone());
            }
        }
    }
    for origin in documents.keys() {
        if documents
            .get(origin.as_str())
            .is_some_and(|document| document.contains_section(section, arg))
            && seen.insert(PathBuf::from(origin.as_str()))
        {
            ensure!(
                origins.len() < 128,
                "Loaded section exceeds the remote source limit"
            );
            origins.push(PathBuf::from(origin.as_str()));
        }
    }
    let mut remote_sources = Vec::new();
    for (index, origin) in origins.iter().enumerate() {
        let raw = origin.to_string_lossy();
        let host = reqwest::Url::parse(&raw)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default();
        let id = hex::encode(Sha256::digest(raw.as_bytes()));
        let source = profile_section_view_source(profile, section, arg, Some(origin))
            .map_err(|error| anyhow!(error))?;
        remote_sources.push(
            json!({"id":id,"host":host,"index":index + 1,"read_only":true,"source":source,
                "document_available":documents.contains_key(raw.as_ref())}),
        );
    }
    let value = json!({"kind":"loaded","profile_path":path,"revision":revision,"section":section,"arg":arg,
        "source":source,"policies":profile.all_policy_names(),"policy_choices":profile.policy_editor_choices(),"dns_script_names":crate::runtime::dns_script_names(profile),"remote_sources":remote_sources});
    ensure!(
        serde_json::to_vec(&value)?.len() <= 60 * 1024 * 1024,
        "Loaded section view exceeds the size limit"
    );
    Ok(value)
}

pub(crate) fn source_document_view(
    profile: &Profile,
    path: &Path,
    revision: Option<u64>,
    documents: &RemoteProfileDocuments,
    section: &str,
    arg: Option<&str>,
    source_id: &str,
) -> Result<Value> {
    profile_section_view_source(profile, section, arg, None).map_err(anyhow::Error::msg)?;
    let document = documents
        .iter()
        .find(|(origin, document)| {
            document.contains_section(section, arg)
                && hex::encode(Sha256::digest(origin.as_bytes())) == source_id
        })
        .map(|(_, document)| document)
        .ok_or_else(|| anyhow!("Remote source document is unavailable; reload the sources"))?;
    let value = json!({"profile_path":path,"revision":revision,"kind":if revision.is_some(){"loaded"}else{"cached"},
        "section":section,"arg":arg,"id":source_id,"read_only":true,"source":document.text.as_ref()});
    ensure!(
        serde_json::to_vec(&value)?.len() <= 60 * 1024 * 1024,
        "Source document exceeds the size limit"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, RemoteIncludeDocument, parse_file_with_remote_includes};
    use std::collections::HashMap;

    #[test]
    fn loaded_mixed_and_nested_remote_views_preserve_order_and_requirements() {
        let root =
            std::env::temp_dir().join(format!("spike-loaded-section-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Profile.conf");
        std::fs::write(&path, "[Host]\nlocal.example.test = 192.0.2.1\n#!include https://config.example.test/main?token=mock-secret\nlast.example.test = 192.0.2.4\n[Proxy]\nLeaf = direct\n[Proxy Group]\nRelay = select,Leaf\n").unwrap();
        let profile = parse_file_with_remote_includes(&path, &ParseOptions::default(), HashMap::from([
            ("https://config.example.test/main?token=mock-secret".into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/main?token=mock-secret"),
                text: "[Host]\nfirst.example.test = 192.0.2.2 #!MACOS-ONLY\n#!include nested\n[Proxy]\nUnused = direct\n".into(),
            }),
            ("https://config.example.test/nested".into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/nested"),
                text: "[Host]\nnested.example.test = 192.0.2.3\n".into(),
            }),
        ])).unwrap();
        // A loaded read must remain independent of subsequent disk changes.
        std::fs::remove_dir_all(root).unwrap();
        let result =
            loaded_section_view(&profile, &path, 7, "Host", None, &Default::default()).unwrap();
        assert_eq!(result["revision"], 7);
        let choices = result["policy_choices"].as_array().unwrap();
        for (name, kind) in [("Leaf", "proxy"), ("Relay", "group"), ("DIRECT", "builtin")] {
            assert!(choices.contains(&serde_json::json!({"name": name, "kind": kind})));
        }
        assert!(!choices.iter().any(|choice| choice["name"] == "Unused"));
        assert_eq!(
            result["source"],
            "[Host]\nlocal.example.test = 192.0.2.1\nfirst.example.test = 192.0.2.2 #!MACOS-ONLY\nnested.example.test = 192.0.2.3\nlast.example.test = 192.0.2.4\n"
        );
        let sources = result["remote_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0]["host"], "config.example.test");
        assert_eq!(sources[0]["id"].as_str().unwrap().len(), 64);
        assert_ne!(sources[0]["id"], sources[1]["id"]);
        assert_eq!(sources[0]["read_only"], true);
        assert!(
            sources[0]["source"]
                .as_str()
                .unwrap()
                .contains("#!MACOS-ONLY")
        );
        assert!(!sources[0].to_string().contains("mock-secret"));
        assert!(!sources[0]["source"].as_str().unwrap().contains("Unused"));
        assert!(
            loaded_section_view(&profile, &path, 7, "Host", Some("bad"), &Default::default())
                .is_err()
        );
        assert!(
            loaded_section_view(
                &profile,
                &path,
                7,
                "Host]\n[Proxy",
                None,
                &Default::default()
            )
            .is_err()
        );
    }
}
