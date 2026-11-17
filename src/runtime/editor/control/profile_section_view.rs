use super::EditorControl;
use crate::runtime::editor::profile_section_view::{
    loaded_section_view, named_section_inventory, source_document_view,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

impl EditorControl {
    pub async fn read_profile_local_rule_resource(
        &self,
        expected_profile: &Path,
        expected_revision: u64,
        expected_binding: Option<&str>,
        request: &crate::runtime::LocalRuleResourceSnapshotRequest,
    ) -> Result<crate::runtime::LocalRuleResourceSnapshotDocument> {
        use crate::runtime::editor::domain_set_editor::{
            bound_local_remote_reference, follow_snapshot_rule_resource,
        };
        let _guard = self.plane.editor_reload_guard().await;
        let snapshot = self.plane.editor_loaded_snapshot();
        let expected_profile = expected_profile.canonicalize()?;
        ensure!(
            self.plane.active_profile_path().canonicalize()? == expected_profile
                && snapshot.profile_path.canonicalize()? == expected_profile
                && request.navigation.declaration.path.canonicalize()? == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            snapshot.revision == expected_revision,
            "Loaded configuration changed; reload the sources"
        );
        let mut navigation = request.navigation.clone();
        navigation.declaration.installed_dir =
            Some(self.plane.editor_directories().state_dir.join("modules"));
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
        let _guard = self.plane.editor_reload_guard().await;
        let snapshot = self.plane.editor_loaded_snapshot();
        ensure!(
            request.source_path.is_none(),
            "Loaded rule resources require a snapshot source selection"
        );
        ensure!(
            self.plane.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            snapshot.revision == expected_revision,
            "Loaded configuration changed; reload the sources"
        );
        crate::runtime::editor::domain_set_editor::read_snapshot_rule_resource(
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
        crate::runtime::editor::profile_section_preview::read_cached_rule_resource(
            profile_path,
            &self.plane.editor_directories().cache_dir,
            Some(&self.plane.editor_directories().state_dir.join("modules")),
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
        let _guard = self.plane.editor_reload_guard().await;
        let snapshot = self.plane.editor_loaded_snapshot();
        ensure!(
            self.plane.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            expected_revision.is_none_or(|revision| revision == snapshot.revision),
            "Loaded configuration changed; reload the sources"
        );
        let inventory =
            named_section_inventory(&snapshot.profile, &snapshot.profile_path, section)?;
        Ok(
            json!({ "kind": "loaded", "profile_path": snapshot.profile_path,
            "revision": snapshot.revision, "binding": null, "section": section,
            "names": inventory["names"], "items": inventory["items"] }),
        )
    }

    pub async fn read_cached_profile_named_section_names(
        &self,
        profile_path: &Path,
        section: &str,
        expected_binding: Option<&str>,
    ) -> Result<Value> {
        crate::runtime::editor::profile_section_preview::read_cached_named_section_names(
            profile_path,
            &self.plane.editor_directories().cache_dir,
            Some(&self.plane.editor_directories().state_dir.join("modules")),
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
        let _guard = self.plane.editor_reload_guard().await;
        let snapshot = self.plane.editor_loaded_snapshot();
        ensure!(
            self.plane.active_profile_path() == expected_profile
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
        crate::runtime::editor::profile_section_preview::read_cached_source_document(
            profile_path,
            &self.plane.editor_directories().cache_dir,
            Some(&self.plane.editor_directories().state_dir.join("modules")),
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
        crate::runtime::editor::profile_section_preview::read_cached_section_view(
            profile_path,
            &self.plane.editor_directories().cache_dir,
            Some(&self.plane.editor_directories().state_dir.join("modules")),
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
        let _guard = self.plane.editor_reload_guard().await;
        let snapshot = self.plane.editor_loaded_snapshot();
        ensure!(
            self.plane.active_profile_path() == expected_profile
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
