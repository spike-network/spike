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
mod domain_set_editor;
mod general_service_preview;
mod mtproto_editor;
#[doc(hidden)]
pub mod named_tunnel_proxy_editor;
#[doc(hidden)]
pub mod named_tunnel_proxy_sources;
#[doc(hidden)]
pub mod offline;
pub mod profile_file_management;
#[doc(hidden)]
pub mod profile_reference_editor;
#[doc(hidden)]
pub mod profile_rename;
#[doc(hidden)]
pub mod profile_section_preview;
mod profile_section_view;
pub use spike_profile_files::source_edit as profile_source_edit;
#[doc(hidden)]
pub mod profile_unlink;
#[doc(hidden)]
pub mod profile_unlink_transaction;
mod tailscale_editor;
#[doc(hidden)]
pub mod tailscale_identities;
pub(crate) mod tailscale_publication;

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
pub use domain_set_editor::{
    DomainSetDocument, DomainSetEditPlan, DomainSetEditRequest, DomainSetReadRequest,
    LocalRuleResourceSnapshotDocument, LocalRuleResourceSnapshotRequest,
    NestedRuleResourceDocument, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
    RuleResourceDocument, RuleResourceEditRequest, RuleResourceReadRequest, RuleResourceSelection,
    RuleResourceSourceEditRequest, RuleResourceSourceRequest, RuleResourceSources,
    RuleResourceViewRequest, plan_domain_set_resource_edit, plan_nested_rule_resource_edit,
    plan_rule_resource_edit, plan_rule_resource_source_edit, read_domain_set_resource,
    read_nested_rule_resource, read_rule_resource, read_rule_resource_sources,
};
pub use general_service_preview::{
    GeneralProxyListenerOverrides, GeneralProxyRemoteAccess,
    GeneralProxyRemoteAccessUnavailableReason, GeneralServiceNotice, GeneralServicePreview,
    GeneralServicePreviewState, migrate_general_proxy_listeners_for_editor,
    migrate_general_proxy_listeners_with_overrides_for_editor,
    preview_general_proxy_remote_access_for_editor,
    preview_general_proxy_remote_access_with_overrides_for_editor, preview_general_services,
    set_general_proxy_remote_access_for_editor,
    set_general_proxy_remote_access_with_overrides_for_editor,
};
pub use mtproto_editor::{
    MTPROTO_EDITOR_FIELDS, update_mtproto_editor_source, validate_mtproto_editor_file,
};
pub use tailscale_editor::{update_tailscale_editor_source, validate_tailscale_editor_file};
