//! Private, cache-only editor projections. No data plane is constructed.

pub use crate::file::management::file_editor_namespace_info;

pub use super::preview_core::document_errors;
#[allow(unused_imports)]
pub(crate) use super::preview_core::{
    CachedEditorModules, CachedSources, fingerprint_bytes, input_fingerprints, load_cached_sources,
    prepare_bound_editor_modules, resource_expand_options, resource_expansions,
    validate_editor_section,
};

pub use super::preview_documents::{
    CachedEntryDeleteRequest, CachedEntryRenameRequest, initialize_managed_linked_document,
    plan_cached_file_entry_rename, plan_cached_file_policy_delete, plan_cached_rule_resource_edit,
    read_cached_editable_rule_resource, read_cached_local_rule_resource,
    read_cached_named_section_names, read_cached_resolved_local_rule_resource,
    read_cached_rule_resource, read_cached_rule_resource_sources, read_cached_section_view,
    read_cached_source_document, rule_resource_error_ids, validate_cached_document,
    validate_cached_document_edit, validate_cached_rule_resource_changes, validate_cached_section,
};

#[allow(unused_imports)]
pub(crate) use super::preview_named_tunnel::cached_named_tunnel_copy_seed;
pub use super::preview_named_tunnel::{
    CachedNamedTunnelEditValidation, CachedNamedTunnelProxyEditPlan, CachedNamedTunnelProxySources,
    CopiedNamedTunnelProxyDraft, NewNamedTunnelProxyDraft, ReadOnlyNamedTunnelProjection,
    plan_cached_copied_named_tunnel_proxy_edit, plan_cached_named_tunnel_proxy_edit,
    prepare_copied_named_tunnel_proxy, prepare_new_named_tunnel_proxy,
    read_cached_named_tunnel_proxy_context, read_cached_named_tunnel_proxy_sources,
    rebind_cached_named_tunnel_proxy_sources_after_rollback,
    rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback,
    verify_cached_named_tunnel_proxy_edit, verify_cached_named_tunnel_proxy_edit_publication,
};

pub use super::preview_rename::{
    CachedProfileRenamePlan, CachedProfileRenameRequest, CachedRenameNamespaceGuard,
    plan_cached_profile_rename, validate_cached_profile_rename_plan,
    validate_cached_profile_rename_result,
};

#[allow(unused_imports)]
pub(crate) use super::preview_keystore::{
    EditorKeystoreCandidate, verify_editor_proxy_keystore_publication_dependencies,
};
pub use super::preview_keystore::{
    EditorKeystoreDraft, EditorKeystoreDraftSource, EditorKeystoreDraftStep,
    EditorProxyKeystoreEditPlan, EditorProxySaveDraft, EditorTestSources,
    verify_editor_proxy_keystore_edit,
};

#[cfg(test)]
mod tests;
