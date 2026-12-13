//! Profile editing, file management and named-tunnel publication.
//!
//! These modules plan and publish changes to profile files on disk. They read
//! runtime state but are not part of the data plane, and data-plane modules do
//! not depend on them.

#![recursion_limit = "256"]

pub(crate) use spike_core::profile;

/// Root items of `spike-core` that the editor needs, under their original
/// module paths.
mod runtime {
    pub(crate) use spike_core::editor_support::*;
}

pub mod control;
pub mod file;
#[doc(hidden)]
pub mod named_tunnel;
#[doc(hidden)]
pub mod offline;
#[doc(hidden)]
pub mod section;
#[doc(hidden)]
pub mod tailscale;
#[doc(hidden)]
pub mod unlink;

pub use spike_profile_files::source_edit as profile_source_edit;

pub use control::EditorControl;
pub use control::EditorTestInputs;
pub use control::{
    EditorDraftConfiguration, EditorDraftDependencies, EditorDraftTestRequest,
    EditorDraftTestSession, EditorDraftTestSource, EditorDraftTestTask, EditorDraftTestTaskStatus,
    EditorHttpProbeResult, EditorProtocolProbeResult, EditorUdpProbeResult,
};
pub use control::{
    EditorPreparedTailscalePublication, EditorStagedTailscaleIdentity,
    EditorTailscaleAuthorizationProgress, EditorTailscaleAuthorizationRequest,
    EditorTailscaleAuthorizationSession, EditorTailscaleAuthorizationStage,
    EditorTailscaleAuthorizationTask, EditorTailscaleAuthorizationTaskStatus,
    EditorTailscaleAuthorizationTaskView, EditorTailscaleCandidateFile,
    EditorTailscaleCopyCreationCheckpoint, EditorTailscaleCopyCreationReceipt,
    EditorTailscaleCopyFileReceipt, EditorTailscaleCopySavePreview, EditorTailscaleFileReceipt,
    EditorTailscaleJournalInspection, EditorTailscaleJournalState, EditorTailscaleRestoreReceipt,
    EditorTailscaleSavePreview, EditorTailscaleSaveRejection,
};
pub use section::domain_set::{
    DomainSetDocument, DomainSetEditPlan, DomainSetEditRequest, DomainSetReadRequest,
    LocalRuleResourceSnapshotDocument, LocalRuleResourceSnapshotRequest,
    NestedRuleResourceDocument, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
    RuleResourceDocument, RuleResourceEditRequest, RuleResourceReadRequest, RuleResourceSelection,
    RuleResourceSourceEditRequest, RuleResourceSourceRequest, RuleResourceSources,
    RuleResourceViewRequest, plan_domain_set_resource_edit, plan_nested_rule_resource_edit,
    plan_rule_resource_edit, plan_rule_resource_source_edit, read_domain_set_resource,
    read_nested_rule_resource, read_rule_resource, read_rule_resource_sources,
};
pub use section::general_service::{
    GeneralProxyListenerOverrides, GeneralProxyRemoteAccess,
    GeneralProxyRemoteAccessUnavailableReason, GeneralServiceNotice, GeneralServicePreview,
    GeneralServicePreviewState, migrate_general_proxy_listeners_for_editor,
    migrate_general_proxy_listeners_with_overrides_for_editor,
    preview_general_proxy_remote_access_for_editor,
    preview_general_proxy_remote_access_with_overrides_for_editor, preview_general_services,
    set_general_proxy_remote_access_for_editor,
    set_general_proxy_remote_access_with_overrides_for_editor,
};
pub use section::mtproto::{
    MTPROTO_EDITOR_FIELDS, update_mtproto_editor_source, validate_mtproto_editor_file,
};
pub use tailscale::editor::{update_tailscale_editor_source, validate_tailscale_editor_file};

#[cfg(test)]
#[derive(serde::Serialize)]
#[serde(transparent)]
pub(crate) struct TestDir(pub std::path::PathBuf);

#[cfg(test)]
impl TestDir {
    pub(crate) fn new(prefix: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    pub(crate) fn canonical(prefix: &str) -> Self {
        let mut dir = Self::new(prefix);
        if let Ok(canonical) = std::fs::canonicalize(&dir.0) {
            dir.0 = canonical;
        }
        dir
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }

    pub(crate) fn join(&self, name: impl AsRef<std::path::Path>) -> std::path::PathBuf {
        self.0.join(name)
    }
}

#[cfg(test)]
impl AsRef<std::path::Path> for TestDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(test)]
impl std::ops::Deref for TestDir {
    type Target = std::path::Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
