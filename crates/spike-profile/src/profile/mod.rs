//! Surge-compatible profile parsing and validation.

mod anytls_cdn;
mod ast;
mod comment;
mod device;
mod dhcp_editor;
mod diag;
mod domain_set_editor;
mod editor;
mod general;
mod general_editor;
mod group_editor;
mod group_schema;
mod host_editor;
mod ip_rewrite;
mod keystore_editor;
mod keystore_rename;
mod linked_editor;
mod linked_graph;
mod linked_materialization;
mod managed;
mod mitm;
mod mitm_editor;
mod module;
mod named_section_editor;
mod panel;
mod parse;
mod policy_file_rename;
#[doc(hidden)]
pub mod policy_priority;
mod policy_rename;
mod ponte_editor;
mod port_forwarding;
mod proxy_listen;
mod proxy_schema;
pub use anytls_cdn::AnyTlsCdn;
mod rewrite_editor;
mod rule_editor;
mod rule_schema;
mod ruleset;
mod ruleset_editor;
mod ruleset_resource_editor;
mod script_editor;
mod section_source;
mod share_link;
mod snell_server_editor;
mod source_catalog;
mod ssid_setting;
mod ssid_setting_editor;
mod subnet;
mod tailscale_editor;
mod testing;
mod testing_editor;
mod validate;
mod websocket_headers;
mod wireguard_editor;

pub use ast::{
    BUILTIN_POLICIES, BUILTIN_REJECT_POLICIES, Entry, IncludeRequirement, Meta, Profile, Section,
    SectionKind, classify_section, is_builtin_reject_policy, normalize_section_name,
    split_section_header,
};
pub use comment::{
    is_full_line_comment, requirement_excludes_current_platform, strip_inline_comment,
};
pub use device::{
    DeviceMapping, MAX_DEVICE_NAME_BYTES, MAX_DEVICES, normalize_mac_address, parse_devices,
    validate_device_name,
};
pub use dhcp_editor::{
    dhcp_editor_fields, update_dhcp_editor_source, validate_dhcp_editor_file,
    validate_dhcp_editor_profile,
};
pub use diag::{Diagnostic, Severity, ValidationReport};
pub use domain_set_editor::{
    DomainSetEntry, DomainSetMutation, RuleResourceEntry, domain_set_entries,
    edit_domain_set_entry, serialize_domain_set_definition,
};
pub use editor::encode_token as encode_profile_csv_token;
pub use editor::{
    ProxyDefinition, ProxyProfileEntry, add_proxy_profile_entry, delete_proxy_profile_entry,
    duplicate_proxy_profile_entry, local_profile_copy, new_profile_source, parse_proxy_definition,
    proxy_profile_entries, serialize_proxy_definition, update_proxy_profile_entry,
    validate_profile_source_edit, validate_rule_source_edit, validate_testing_source_edit,
};
pub use general::{
    GENERAL_KEYS, GeneralKeySpec, GeneralPlatform, GeneralValueKind, check_general_value,
    is_known_general_key, lookup_general_key, validate_general_keys,
};
pub use general_editor::dhcp_profile_entries;
pub use general_editor::ponte_profile_entries;
pub use general_editor::snell_server_profile_entries;
pub use general_editor::{
    GeneralEntryValueChange, GeneralProfileEntry, GeneralValueChange, ProfileEntryValueChange,
    ProfileKeyValueEntry, ProfileValueChange, general_profile_entries,
    migrate_general_proxy_listeners, mitm_profile_entries, mtproto_profile_entries,
    tailscale_profile_entries, update_general_profile_entry_values, update_general_profile_values,
    update_mitm_profile_entry_values, update_mitm_profile_values,
    update_mtproto_profile_entry_values, update_mtproto_profile_values,
    update_tailscale_profile_entry_values, update_tailscale_profile_values,
    update_wireguard_fragment_entry_values, update_wireguard_fragment_values,
    update_wireguard_profile_entry_values, update_wireguard_profile_values,
    wireguard_fragment_entries, wireguard_profile_entries,
};
pub use general_editor::{
    testing_profile_entries, update_testing_profile_entry_values, update_testing_profile_values,
};
pub use group_editor::{
    GroupDefinition, GroupNetworkConditions, GroupProfileEntry, add_group_profile_entry,
    delete_group_profile_entry, duplicate_group_profile_entry, group_network_conditions,
    group_profile_entries, parse_group_definition, replace_group_network_conditions,
    serialize_group_definition, update_group_profile_entry,
};
pub use group_schema::{
    COMMON_GROUP_PARAMS, DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS, GROUP_TYPES, GroupTypeSchema,
    ParsedGroup, is_subnet_condition_parameter, lookup_group_type, parse_group_body,
    validate_groups,
};
pub use host_editor::{
    HostDefinition, HostProfileEntry, add_host_profile_entry, delete_host_profile_entry,
    host_profile_entries, move_host_profile_entry, serialize_host_definition,
    update_host_profile_entry,
};
pub use ip_rewrite::{IpRewriteAction, IpRewriteRule, IpRewriteRules, parse_ip_rewrite_definition};
pub use keystore_editor::{
    KeystoreDefinition, KeystoreKind, KeystoreProfileEntry, KeystoreProfileMutation,
    KeystoreReferenceChange, ResolvedKeystoreDefinition, edit_keystore_profile_entry,
    keystore_form_values, keystore_profile_entries, keystore_reference_changes,
    keystore_reference_errors, parse_keystore_definition, resolve_keystore_definition,
    resolve_mitm_keystore_material, serialize_keystore_definition, update_keystore_form_values,
};
pub use linked_editor::{
    LinkedProfileEditPlan, LinkedProfileSection, linked_managed_profile_edit_copy,
    linked_managed_profile_graph_copy, linked_profile_copy, linked_profile_edit_copy,
    linked_profile_edit_plan, linked_profile_graph_copy, linked_profile_sections,
    unlink_materialized_profile_section,
};
#[doc(hidden)]
pub use linked_graph::{
    LinkedSectionGraphPlan, LinkedSectionGraphReference, PlannedLinkedSectionDocument,
    merge_linked_section_graphs, plan_linked_section_graph, plan_named_tunnel_copy_graph,
    plan_named_tunnel_module_copy_graph,
};
pub use linked_materialization::materialize_linked_profile_section;
pub use managed::ManagedConfig;
pub use mitm::{MitmProfileSettings, MitmServerCertificate, parse_mitm_server_certificates};
pub use mitm_editor::{MITM_EDITOR_KEYS, MitmEditorKeySpec, MitmEditorValueKind};
#[doc(hidden)]
pub use module::{
    ModuleHeaderField, ModuleInstanceArguments, ModuleResolvedDeclaration, ModuleResolvedSource,
    ModuleSourceArguments, ModuleSourceInfo, ModuleSourceOverrides, apply_module_layer,
    apply_profile_modules_with_arguments, apply_profile_modules_with_installs,
    apply_profile_modules_with_planned_sources, apply_profile_modules_with_source_arguments,
    apply_profile_modules_with_sources, expand_module_source_arguments, inspect_module_source,
    module_argument_placeholders, module_editor_source_origin, parse_module_source_with_arguments,
    parse_planned_module_source_with_arguments, profile_has_remote_modules,
    profile_local_module_import, profile_module_names, read_module_declaration_arguments,
    resolve_profile_module_sources, resolve_profile_module_sources_with_arguments,
    update_module_declaration_argument, update_module_default_argument,
    validate_module_argument_overrides,
};
pub use named_section_editor::delete_named_profile_section;
pub use panel::{PanelContent, PanelDefinition, PanelStyle};
pub use parse::{
    MAX_PROFILE_DOCUMENT_BYTES, ParseError, ParseOptions, host_set_reference, parse_file,
    parse_str, profile_source_metadata,
};
#[doc(hidden)]
pub use parse::{
    RemoteIncludeDocument, parse_file_with_bound_sources, parse_file_with_local_sources,
    parse_file_with_remote_includes, parse_planned_profile, resolve_include_path,
    resolve_remote_include_url,
};
pub use policy_file_rename::{
    PolicyFileEdit, PolicyFileRenamePlan, plan_file_keystore_rename, plan_file_policy_delete,
    plan_file_policy_rename, plan_resolved_file_entry_rename, plan_resolved_file_policy_delete,
};
pub use policy_rename::{PolicyRenameResult, rename_policy_profile_entries};
pub use ponte_editor::{
    ponte_editor_fields, update_ponte_editor_source, validate_ponte_editor_file,
    validate_ponte_editor_profile,
};
pub use port_forwarding::{
    PortForwardingConfig, parse_line as parse_port_forwarding_definition, parse_port_forwarding,
};
pub use proxy_listen::{
    HttpProxyListenEntry, ProxyListenProtocol, ProxyListenerFields, ProxyListenerRemoteAccess,
    parse_http_proxy_listeners, parse_proxy_listen_addresses, proxy_listen_entries,
    proxy_listener_fields, proxy_listener_remote_access, serialize_proxy_listen_entries,
    serialize_proxy_listener_fields, set_proxy_listener_remote_access,
};
pub use proxy_schema::{
    COMMON_PROXY_PARAMS, PROXY_TYPES, ParsedProxy, ProxyLayout, ProxyTypeSchema, lookup_proxy_type,
    parse_proxy_body, proxy_parameter_choices, validate_proxies,
};
pub use proxy_schema::{
    ProxyEditorPresentation, proxy_editor_parameter_choices, proxy_editor_parameters,
    proxy_editor_presentation,
};
pub use rewrite_editor::{
    REWRITE_EDITOR_SECTIONS, RewriteProfileEntry, RewriteProfileMutation,
    edit_rewrite_profile_entry, rewrite_profile_entries, rewrite_profile_entries_with_disabled,
};
pub use rule_editor::{
    RuleDefinition, RuleProfileEntry, RuleProfileNote, add_rule_profile_entry,
    delete_rule_profile_entry, move_rule_profile_entry, parse_rule_definition,
    parse_rule_modifiers, rule_profile_entries, rule_profile_notes, serialize_rule_definition,
    set_rule_profile_entry_enabled, update_rule_profile_entry,
};
#[doc(hidden)]
pub use rule_schema::validate_expanded_pre_matching_rule;
pub use rule_schema::{
    FLAG_MODIFIERS, ParsedRule, RULE_TYPES, RuleArity, RuleTypeSchema, collect_rules,
    lookup_rule_type, parse_rule_line, referenced_rule_scripts, split_rule_csv,
    supports_pre_matching, validate_rule_line, validate_rules,
};
pub use ruleset::{
    BUILTIN_RULESETS, DEFAULT_MAX_EXPANDED_RULE_BYTES, DEFAULT_MAX_RULESET_SOURCE_BYTES,
    DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES, DEFAULT_RULESET_UPDATE_INTERVAL, ExpandOptions,
    ExpandReport, ExpandedRule, ExpandedRuleDeclaration, ExpandedSetScope, RemoteRuleset,
    RulesetSourceReference, RulesetSourceReferences, RulesetSourceTypes, builtin_ruleset,
    collect_remote_ruleset_urls, collect_remote_rulesets, expand_profile_rules,
    expand_set_reference, expand_set_reference_from_entry, merge_remote_ruleset,
    resolve_ruleset_local_path, validate_rulesets,
};
pub use ruleset_editor::{
    RulesetDefinition, RulesetProfileEntry, RulesetProfileMutation, edit_ruleset_profile_entry,
    parse_ruleset_definition, ruleset_profile_entries, serialize_ruleset_definition,
    validate_ruleset_file, validate_ruleset_profile, validate_ruleset_source_edit,
};
pub use ruleset_resource_editor::{
    edit_ruleset_resource_entry, ruleset_resource_disabled_entries, ruleset_resource_entries,
    set_ruleset_resource_entry_enabled,
};
pub use script_editor::{
    ScriptProfileEntry, ScriptSourceDefinition, add_script_profile_entry,
    delete_script_profile_entry, move_script_profile_entry, script_profile_entries,
    serialize_script_source_definition, update_script_profile_entry,
};
pub use section_source::{
    ProfileSectionReplacement, ProfileSectionSource, locate_profile_section,
    plan_profile_section_replacement, replace_section_text,
};
pub use share_link::{ImportedProxy, ShareLinkImport, import_share_link, import_share_links};
pub use snell_server_editor::{
    snell_server_editor_fields, update_snell_server_editor_source,
    validate_snell_server_editor_file, validate_snell_server_editor_profile,
};
pub use source_catalog::{
    ProfileSectionPhysicalSource, ProfileSectionSourceCatalog, profile_named_section_names,
    profile_section_source_catalog, profile_section_view_source,
};
pub use ssid_setting::{SsidSetting, SsidSettingOverrides, SsidSettings, TfoBehaviour};
pub use ssid_setting_editor::{
    SsidSettingDefinition, SsidSettingFormChange, edit_ssid_setting_profile_entry,
    parse_ssid_setting_definition, serialize_ssid_setting_definition, ssid_setting_editor_fields,
    ssid_setting_form_values, ssid_setting_profile_entries, update_ssid_setting_form_values,
    validate_ssid_setting_source_edit,
};
pub use subnet::{SubnetExpression, SubnetNetwork, SubnetNetworkType};
pub use tailscale_editor::{
    TAILSCALE_EDITOR_KEYS, TailscaleEditorKeySpec, copy_tailscale_profile_fragment,
    materialize_tailscale_profile_fragment,
};
pub use testing::{
    DEFAULT_THROUGHPUT_CONCURRENCY, DEFAULT_THROUGHPUT_DURATION, DEFAULT_THROUGHPUT_UPLOAD_BYTES,
    MAX_THROUGHPUT_CONCURRENCY, MAX_THROUGHPUT_DURATION, MAX_THROUGHPUT_TRANSFER_BYTES,
    TestingConfig,
};
pub use testing_editor::{
    testing_editor_fields, update_testing_editor_source, validate_testing_editor_file,
    validate_testing_editor_profile,
};
pub use validate::{ValidateOptions, validate};
pub use websocket_headers::{parse_websocket_headers, serialize_websocket_headers};
pub use wireguard_editor::{
    WIREGUARD_EDITOR_KEYS, WireGuardEditorBlock, WireGuardEditorKeySpec,
    copy_wireguard_profile_fragment, materialize_wireguard_profile_fragment,
    wireguard_editor_blocks,
};
