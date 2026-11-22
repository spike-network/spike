//! Offline profile editing: the JSON request surface that native editors use
//! to read, plan and save profile files without a running engine.

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
mod graph_copy;
mod managed_graph;
mod named_tunnel_copy;
mod section_graph;
use spike_core::profile::{
    COMMON_GROUP_PARAMS, COMMON_PROXY_PARAMS, DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS,
    GENERAL_KEYS, GROUP_TYPES, GeneralEntryValueChange, GeneralPlatform, GeneralValueChange,
    GeneralValueKind, GroupDefinition, PROXY_TYPES, ParseOptions, ProxyDefinition, ProxyLayout,
    add_group_profile_entry, add_proxy_profile_entry, check_general_value,
    delete_group_profile_entry, delete_proxy_profile_entry, duplicate_group_profile_entry,
    duplicate_proxy_profile_entry, general_profile_entries, group_network_conditions,
    group_profile_entries, local_profile_copy, lookup_general_key, lookup_group_type,
    new_profile_source, parse_group_body, parse_group_definition, parse_proxy_definition,
    parse_str, proxy_parameter_choices, proxy_profile_entries, rename_policy_profile_entries,
    replace_group_network_conditions, serialize_group_definition, serialize_proxy_definition,
    update_general_profile_entry_values, update_general_profile_values, update_group_profile_entry,
    update_proxy_profile_entry, validate_profile_source_edit,
};

#[cfg(test)]
pub(crate) static NEXT_TEST_ROOT_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub fn named_tunnel_copy_sources(
    id: u64,
) -> Result<std::sync::Arc<crate::profile_unlink_transaction::CachedNamedTunnelCopyGraphSources>> {
    named_tunnel_copy::sources(id)
}

// Editor emphasis only; all schema parameters remain available and round-trip unchanged.
fn group_editor_primary_parameters(name: &str) -> &'static [&'static str] {
    match name {
        "select" => &["hidden", "underlying-proxy"],
        "url-test" | "url" => &[
            "hidden",
            "underlying-proxy",
            "interval",
            "tolerance",
            "timeout",
            "evaluate-before-use",
            "no-alert",
        ],
        "fallback" => &[
            "hidden",
            "underlying-proxy",
            "interval",
            "timeout",
            "evaluate-before-use",
            "no-alert",
        ],
        "load-balance" => &[
            "hidden",
            "underlying-proxy",
            "persistent",
            "interval",
            "timeout",
            "evaluate-before-use",
        ],
        "smart" => &[
            "hidden",
            "underlying-proxy",
            "policy-priority",
            "evaluate-before-use",
        ],
        "subnet" | "ssid" => &["hidden", "default"],
        _ => &[],
    }
}

fn group_editor_parameters(name: &str, parameters: &[&'static str]) -> Vec<&'static str> {
    if matches!(name, "subnet" | "ssid") {
        return vec!["default", "cellular", "hidden", "icon-url"];
    }
    parameters
        .iter()
        .chain(COMMON_GROUP_PARAMS)
        .copied()
        .collect()
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    ResolveEditorKeystoreDraftSelections {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        keystore: Box<crate::profile_section_preview::EditorKeystoreDraft>,
        since_step: usize,
        values: Vec<Option<String>>,
    },
    ReadEditorKeystoreDraft {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        keystore: Box<crate::profile_section_preview::EditorKeystoreDraft>,
    },
    PlanEditorKeystoreDraftRename {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
        name: String,
        keystore: Option<Box<crate::profile_section_preview::EditorKeystoreDraft>>,
    },
    PreviewEditorKeystoreDraft {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: Option<String>,
        keystore: Option<Box<crate::profile_section_preview::EditorKeystoreDraft>>,
    },
    PlanEditorProxyKeystoreEdit {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        node: Box<crate::profile_section_preview::EditorProxySaveDraft>,
        keystore: Box<crate::profile_section_preview::EditorKeystoreDraft>,
        #[serde(default)]
        acknowledge_shared_references: bool,
    },
    VerifyEditorProxyKeystoreEdit {
        plan: Box<crate::profile_section_preview::EditorProxyKeystoreEditPlan>,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        #[serde(default)]
        runtime_reloaded: bool,
    },
    PlanCachedProfileUnlink {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: spike_core::profile::LinkedProfileSection,
        expected_binding: Option<String>,
    },
    PrepareCachedProfileSectionGraph {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: spike_core::profile::LinkedProfileSection,
        expected_binding: Option<String>,
    },
    PrepareCachedNamedTunnelCopyGraph {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: spike_core::profile::LinkedProfileSection,
        new_name: String,
        expected_binding: Option<String>,
    },
    PrepareCopiedNamedTunnelProxyGraph {
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: spike_core::profile::ProxyDefinition,
    },
    PrepareNamedTunnelProxyCopy {
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: spike_core::profile::ProxyDefinition,
    },
    RebindNamedTunnelCopyAfterRollback {
        id: u64,
        proxy_path: std::path::PathBuf,
        definition: spike_core::profile::ProxyDefinition,
        restored: Vec<crate::profile_source_edit::PublishedProfileSource>,
        #[serde(default)]
        cache_handoff: bool,
    },
    PrepareCachedNamedTunnelCopySave {
        id: u64,
        draft: Box<crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft>,
        keystore: Option<Box<crate::profile_section_preview::EditorKeystoreDraft>>,
        #[serde(default)]
        acknowledge_shared_keystore: bool,
    },
    PreviewCachedNamedTunnelCopyKeystore {
        id: u64,
        draft: Box<crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft>,
        keystore: Box<crate::profile_section_preview::EditorKeystoreDraft>,
    },
    VerifyCachedNamedTunnelCopySave {
        id: u64,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        #[serde(default)]
        cache_handoff: bool,
    },
    ReleaseCachedNamedTunnelCopy {
        id: u64,
    },
    PrepareCachedProfileSectionUnlink {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: spike_core::profile::LinkedProfileSection,
        expected_binding: Option<String>,
    },
    VerifyCachedProfileSectionGraph {
        id: u64,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        #[serde(default)]
        cache_handoff: bool,
    },
    ReleaseCachedProfileSectionGraph {
        id: u64,
    },
    PrepareCachedProfileGraphCopy {
        path: std::path::PathBuf,
        target: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: Option<String>,
        #[serde(default)]
        sections: Vec<spike_core::profile::LinkedProfileSection>,
    },
    VerifyCachedProfileGraphCopy {
        id: u64,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
    },
    ReleaseCachedProfileGraphCopy {
        id: u64,
    },
    PrepareCachedManagedProfileGraph {
        request: crate::profile_unlink_transaction::CachedManagedLinkedCopyRequest,
        target: std::path::PathBuf,
    },
    CommitCachedManagedProfileGraph {
        id: u64,
        published: Vec<crate::profile_source_edit::PublishedProfileSource>,
        checkpoint: Option<std::path::PathBuf>,
    },
    #[cfg(any(unix, windows))]
    SaveCachedManagedProfileGraphCheckpoint {
        id: u64,
        path: std::path::PathBuf,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        #[serde(default)]
        creating: bool,
        #[serde(default)]
        publishing: bool,
        #[serde(default)]
        restoring: bool,
    },
    #[cfg(any(unix, windows))]
    RestoreCachedManagedProfileGraphCheckpoint {
        path: std::path::PathBuf,
        kind: managed_graph::CheckpointKind,
    },
    #[cfg(any(unix, windows))]
    BeginCachedManagedProfileGraphCheckpointRollback {
        path: std::path::PathBuf,
        kind: managed_graph::CheckpointKind,
        restoring: std::path::PathBuf,
    },
    VerifyCachedManagedProfileGraph {
        id: u64,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
    },
    #[cfg(any(unix, windows))]
    VerifyCachedManagedProfileGraphRollback {
        id: u64,
    },
    ReleaseCachedManagedProfileGraph {
        id: u64,
    },
    VerifyCachedProfileUnlink {
        plan: crate::profile_unlink_transaction::CachedProfileUnlinkPlan,
        published_identity: Option<[u64; 2]>,
    },
    VerifyCachedProfileUnlinkPublication {
        plan: crate::profile_unlink_transaction::CachedProfileUnlinkPlan,
        published_identity: [u64; 2],
    },
    PrepareCopiedNamedTunnelProxy {
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: ProxyDefinition,
    },
    PlanBoundCopiedNamedTunnelProxyEdit {
        original_name: String,
        request: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    },
    PrepareNewNamedTunnelProxy {
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: ProxyDefinition,
    },
    RebindCachedNamedTunnelProxySourcesAfterRollback {
        envelope: crate::profile_section_preview::CachedNamedTunnelProxyEditPlan,
        restored: Vec<crate::named_tunnel_proxy_sources::PublishedNamedTunnelSource>,
        proxy_path: std::path::PathBuf,
        definition: ProxyDefinition,
        expected_binding: String,
        #[serde(default)]
        runtime_reloaded: bool,
    },
    CachedNamedTunnelProxySources {
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: ProxyDefinition,
        expected_binding: Option<String>,
    },
    PlanCachedNamedTunnelProxyEdit {
        cache_dir: std::path::PathBuf,
        expected_namespace_binding: String,
        request: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    },
    PlanCachedCopiedNamedTunnelProxyEdit {
        cache_dir: std::path::PathBuf,
        expected_namespace_binding: String,
        original_name: String,
        request: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    },
    VerifyCachedNamedTunnelProxyEdit {
        envelope: crate::profile_section_preview::CachedNamedTunnelProxyEditPlan,
        published: Option<Vec<crate::named_tunnel_proxy_sources::PublishedNamedTunnelSource>>,
    },
    CachedNamedTunnelProxyContext {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: ProxyDefinition,
        expected_binding: Option<String>,
    },
    VerifyCachedNamedTunnelProxyEditPublication {
        envelope: crate::profile_section_preview::CachedNamedTunnelProxyEditPlan,
        published: Vec<crate::named_tunnel_proxy_sources::PublishedNamedTunnelSource>,
    },
    NamedTunnelProxySources {
        profile_path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        definition: ProxyDefinition,
        installed_dir: Option<std::path::PathBuf>,
    },
    PlanBoundNamedTunnelProxyEdit {
        #[serde(flatten)]
        request: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
    },
    VerifyNamedTunnelProxyEditSources {
        plan: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyEditPlan,
        published: Option<Vec<crate::named_tunnel_proxy_sources::PublishedNamedTunnelSource>>,
    },
    RebindNamedTunnelProxySourcesAfterRollback {
        profile_path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        definition: ProxyDefinition,
        installed_dir: Option<std::path::PathBuf>,
        plan: crate::named_tunnel_proxy_sources::BoundNamedTunnelProxyEditPlan,
        restored: Vec<crate::named_tunnel_proxy_sources::PublishedNamedTunnelSource>,
        expected_binding: String,
    },
    PlanNamedTunnelProxyEdit {
        #[serde(flatten)]
        request: crate::named_tunnel_proxy_editor::NamedTunnelProxyDraft,
    },
    CachedNamedSectionNames {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: String,
        expected_binding: Option<String>,
    },
    TestingSchema {},
    DhcpSchema {},
    SnellServerSchema {},
    PonteSchema {},
    SsidSettingSchema {},
    SsidSettingEntries {
        source: String,
    },
    ParseSsidSetting {
        body: String,
    },
    SerializeSsidSetting {
        definition: spike_core::profile::SsidSettingDefinition,
    },
    SsidSettingFormValues {
        definition: spike_core::profile::SsidSettingDefinition,
    },
    UpdateSsidSettingForm {
        definition: spike_core::profile::SsidSettingDefinition,
        changes: Vec<spike_core::profile::SsidSettingFormChange>,
    },
    EditSsidSettingEntry {
        source: String,
        mutation: spike_core::profile::RewriteProfileMutation,
    },
    PonteEntries {
        source: String,
    },
    UpdatePonteSource {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
    },
    ValidatePonteFile {
        path: String,
    },
    SnellServerEntries {
        source: String,
    },
    UpdateSnellServerSource {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
    },
    ValidateSnellServerFile {
        path: String,
    },
    DhcpEntries {
        source: String,
    },
    UpdateDhcpSource {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
    },
    ValidateDhcpFile {
        path: String,
    },
    TestingEntries {
        source: String,
    },
    UpdateTestingSource {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
        #[serde(default)]
        fragment: bool,
    },
    ValidateTestingFile {
        path: String,
    },
    TailscaleSchema {},
    TailscaleEntries {
        source: String,
        name: String,
    },
    UpdateTailscaleSource {
        source: String,
        name: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
        #[serde(default)]
        fragment: bool,
    },
    ValidateTailscaleFile {
        path: String,
        name: String,
    },
    MtprotoSchema {},
    MtprotoEntries {
        source: String,
    },
    UpdateMtprotoSource {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
        #[serde(default)]
        fragment: bool,
    },
    ValidateMtprotoFile {
        path: String,
    },
    WireguardSchema {},
    WireguardEntries {
        source: String,
        name: String,
        #[serde(default)]
        fragment: bool,
    },
    WireguardBlocks {
        source: String,
        name: String,
        #[serde(default)]
        fragment: bool,
    },
    ParseWireguardPeers {
        value: String,
    },
    SerializeWireguardPeers {
        peers: Vec<spike_core::runtime::WireGuardPeerEditorDefinition>,
    },
    UpdateWireguardSource {
        source: String,
        name: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
        #[serde(default)]
        blocks: Vec<spike_core::runtime::WireGuardBlockChange>,
        #[serde(default)]
        fragment: bool,
    },
    ValidateWireguardFile {
        path: String,
        name: String,
    },
    ImportKeystoreFile {
        path: String,
        kind: String,
        password: Option<String>,
    },
    KeystoreFormValues {
        definition: spike_core::profile::KeystoreDefinition,
    },
    UpdateKeystoreFields {
        definition: spike_core::profile::KeystoreDefinition,
        changes: std::collections::BTreeMap<String, Option<String>>,
    },
    KeystoreEntries {
        source: String,
    },
    ParseKeystoreDefinition {
        body: String,
    },
    SerializeKeystoreDefinition {
        definition: spike_core::profile::KeystoreDefinition,
    },
    EditKeystoreEntry {
        source: String,
        mutation: spike_core::profile::KeystoreProfileMutation,
    },
    RewriteFormSchema {
        section: String,
    },
    NewRewriteForm {
        section: String,
    },
    ParseRewriteForm {
        section: String,
        body: String,
    },
    SerializeRewriteForm {
        section: String,
        definition: spike_core::runtime::RewriteFormDefinition,
    },
    RewriteSourceConfiguration {
        source: String,
    },
    RewriteEntries {
        source: String,
        section: String,
        #[serde(default)]
        include_disabled: bool,
    },
    ValidateRewriteBody {
        section: String,
        body: String,
    },
    EditRewriteEntry {
        source: String,
        section: String,
        mutation: spike_core::profile::RewriteProfileMutation,
    },
    ScriptEditorEnvironment {
        mock_type: String,
        declaration: Option<String>,
    },
    ReadScriptSource {
        path: std::path::PathBuf,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
    },
    DomainSetEntries {
        source: String,
    },
    DomainSetSchema {},
    SerializeDomainSet {
        definition: spike_core::profile::RulesetDefinition,
    },
    EditDomainSetEntry {
        source: String,
        mutation: spike_core::profile::DomainSetMutation,
    },
    ReadDomainSetResource {
        #[serde(flatten)]
        request: crate::DomainSetReadRequest,
    },
    PlanDomainSetResourceEdit {
        #[serde(flatten)]
        request: crate::DomainSetEditRequest,
    },
    RulesetResourceEntries {
        source: String,
    },
    EditRulesetResourceEntry {
        source: String,
        mutation: spike_core::profile::RulesetProfileMutation,
    },
    RulesetResourceDisabledEntries {
        source: String,
    },
    SetRulesetResourceEntryEnabled {
        source: String,
        line: usize,
        expected_raw_line: String,
        enabled: bool,
    },
    ReadRuleResource {
        #[serde(flatten)]
        request: crate::RuleResourceReadRequest,
    },
    PlanRuleResourceEdit {
        #[serde(flatten)]
        request: crate::RuleResourceEditRequest,
    },
    ReadNestedRuleResource {
        #[serde(flatten)]
        request: crate::NestedRuleResourceReadRequest,
    },
    PlanNestedRuleResourceEdit {
        #[serde(flatten)]
        request: crate::NestedRuleResourceEditRequest,
    },
    ReadRuleResourceSources {
        #[serde(flatten)]
        request: crate::RuleResourceSourceRequest,
    },
    PlanRuleResourceSourceEdit {
        #[serde(flatten)]
        request: crate::RuleResourceSourceEditRequest,
    },
    PlanScriptSourceEdit {
        path: std::path::PathBuf,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
        expected_sha256: String,
        expected_script_path: std::path::PathBuf,
        content: String,
    },
    ValidateScriptSourceSyntax {
        content: String,
    },
    PlanScriptSourceCopy {
        #[serde(flatten)]
        request: spike_core::runtime::ScriptSourceCopyRequest,
    },
    MitmSourceConfiguration {
        source: String,
    },
    FileMitmCaMaterial {
        path: std::path::PathBuf,
    },
    GenerateMitmCa {},
    InspectMitmCa {
        material: spike_core::runtime::MitmCaMaterial,
    },
    MitmSchema {},
    MitmEntries {
        source: String,
    },
    UpdateMitmValues {
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
    },
    UpdateMitmEntryValues {
        source: String,
        changes: Vec<spike_core::profile::ProfileEntryValueChange>,
    },
    ModuleSourceInfo {
        source: String,
    },
    ScriptEntries {
        source: String,
        section: Option<String>,
    },
    ScriptSchema {},
    SerializeScript {
        definition: spike_core::runtime::ScriptEditorDefinition,
    },
    UpdateScriptEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: spike_core::runtime::ScriptEditorDefinition,
    },
    AddScriptEntry {
        source: String,
        name: String,
        definition: spike_core::runtime::ScriptEditorDefinition,
        section: String,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
    },
    DeleteScriptEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
    MoveScriptEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
    HostEntries {
        source: String,
    },
    SerializeHost {
        definition: spike_core::profile::HostDefinition,
    },
    UpdateHostEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: spike_core::profile::HostDefinition,
    },
    AddHostEntry {
        source: String,
        definition: spike_core::profile::HostDefinition,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
    },
    DeleteHostEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
    MoveHostEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
    RuleEntries {
        source: String,
    },
    RuleSchema {},
    RulesetSchema {},
    RulesetEntries {
        source: String,
        name: String,
    },
    SerializeRuleset {
        definition: spike_core::profile::RulesetDefinition,
    },
    EditRulesetEntry {
        source: String,
        name: String,
        mutation: spike_core::profile::RulesetProfileMutation,
    },
    ValidateRulesetFile {
        path: std::path::PathBuf,
        name: String,
        installed_dir: Option<std::path::PathBuf>,
    },
    RuleModifiers {
        body: String,
    },
    SerializeRule {
        definition: spike_core::profile::RuleDefinition,
    },
    UpdateRuleEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: spike_core::profile::RuleDefinition,
    },
    AddRuleEntry {
        source: String,
        definition: spike_core::profile::RuleDefinition,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
        #[serde(default)]
        comment: Option<String>,
    },
    DeleteRuleEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
    MoveRuleEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
    RuleNotes {
        source: String,
    },
    SetRuleEntryEnabled {
        source: String,
        line: usize,
        expected_raw_line: String,
        enabled: bool,
    },
    GeneralEntries {
        source: String,
    },
    MigrateGeneralProxyListeners {
        source: String,
        mixed_port_override: Option<u16>,
        startup_overrides: Option<crate::GeneralProxyListenerOverrides>,
    },
    UpdateGeneralValues {
        source: String,
        changes: Vec<GeneralValueChange>,
    },
    GeneralSchema {},
    GeneralServicePreview {
        source: String,
    },
    GeneralProxyRemoteAccess {
        source: String,
        mixed_port_override: Option<u16>,
        startup_overrides: Option<crate::GeneralProxyListenerOverrides>,
    },
    SetGeneralProxyRemoteAccess {
        source: String,
        mixed_port_override: Option<u16>,
        startup_overrides: Option<crate::GeneralProxyListenerOverrides>,
        enabled: bool,
    },
    ParseControllerAccess {
        value: String,
    },
    ProxyListenEntries {
        protocol: spike_core::profile::ProxyListenProtocol,
        value: String,
    },
    SerializeProxyListenEntries {
        protocol: spike_core::profile::ProxyListenProtocol,
        baseline: String,
        addresses: Vec<String>,
    },
    ProxyListenerFields {
        protocol: spike_core::profile::ProxyListenProtocol,
        value: String,
    },
    SerializeProxyListenerFields {
        protocol: spike_core::profile::ProxyListenProtocol,
        baseline: String,
        listeners: Vec<spike_core::profile::ProxyListenerFields>,
    },
    ProxyListenerRemoteAccess {
        protocol: spike_core::profile::ProxyListenProtocol,
        value: String,
    },
    SetProxyListenerRemoteAccess {
        protocol: spike_core::profile::ProxyListenProtocol,
        baseline: String,
        enabled: bool,
    },
    SerializeControllerAccess {
        host: String,
        port: String,
        password: String,
    },
    UpdateGeneralEntryValues {
        source: String,
        changes: Vec<GeneralEntryValueChange>,
    },
    ValidateGeneralValues {
        values: std::collections::BTreeMap<String, String>,
        source: Option<String>,
    },
    NewDocument {},
    LocalDocumentCopy {
        source: String,
    },
    LinkedDocumentSections {
        source: String,
    },
    LinkedDocumentCopy {
        source: String,
        reference: String,
        sections: Vec<spike_core::profile::LinkedProfileSection>,
        editable_sections: Option<Vec<spike_core::profile::LinkedProfileSection>>,
    },
    LinkedDocumentEditPlan {
        source: String,
        editable_sections: Vec<spike_core::profile::LinkedProfileSection>,
    },
    LinkedManagedDocumentCopy {
        source: String,
        sections: Vec<spike_core::profile::LinkedProfileSection>,
        editable_sections: Vec<spike_core::profile::LinkedProfileSection>,
    },
    ValidateDocumentEdit {
        original: String,
        source: String,
    },
    DocumentInfo {
        source: String,
    },
    FileErrors {
        path: std::path::PathBuf,
    },
    RuleResourceErrorIds {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    },
    FileEditorNamespaceInfo {
        path: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    },
    ValidateCachedDocument {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: Option<String>,
    },
    PrepareCachedLinkedCopy {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        sections: Vec<spike_core::profile::LinkedProfileSection>,
        expected_binding: String,
    },
    PrepareCachedManagedLinkedCopy {
        request: crate::profile_unlink_transaction::CachedManagedLinkedCopyRequest,
    },
    InitializeBoundManagedLinkedDocument {
        request: crate::profile_unlink_transaction::CachedManagedLinkedCopyRequest,
        candidate_path: std::path::PathBuf,
        candidate_identity: [u64; 2],
    },
    ValidateCachedDocumentEdit {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        edited_paths: Vec<std::path::PathBuf>,
        expected_guard: Option<String>,
        allowed_error_ids: Option<Vec<String>>,
    },
    ValidateCachedSection {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: String,
        arg: Option<String>,
        expected_binding: Option<String>,
    },
    InitializeManagedLinkedDocument {
        original_path: std::path::PathBuf,
        original_source: String,
        candidate_path: std::path::PathBuf,
        sections: Vec<spike_core::profile::LinkedProfileSection>,
        editable_sections: Vec<spike_core::profile::LinkedProfileSection>,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    },
    FilePolicyNames {
        path: std::path::PathBuf,
    },
    FileClientCertificateNames {
        path: std::path::PathBuf,
    },
    FileSshPrivateKeyNames {
        path: std::path::PathBuf,
    },
    FileDnsScriptNames {
        path: std::path::PathBuf,
    },
    FileSectionSource {
        path: std::path::PathBuf,
        section: String,
        arg: Option<String>,
    },
    FileSectionSources {
        path: std::path::PathBuf,
        section: String,
        arg: Option<String>,
    },
    CachedSectionView {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: String,
        arg: Option<String>,
        expected_binding: Option<String>,
    },
    CachedSourceDocument {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: String,
        arg: Option<String>,
        source_id: String,
        expected_binding: String,
    },
    CachedRuleResource {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        declaration: crate::RuleResourceViewRequest,
    },
    CachedLocalRuleResource {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: Option<String>,
        namespace_binding: Option<String>,
        resource: crate::LocalRuleResourceSnapshotRequest,
    },
    CachedEditableRuleResource {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: Option<String>,
        request: crate::NestedRuleResourceReadRequest,
    },
    CachedRuleResourceSources {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        request: crate::RuleResourceSourceRequest,
    },
    PlanCachedRuleResourceEdit {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        expected_binding: String,
        request: crate::NestedRuleResourceEditRequest,
    },
    ValidateCachedRuleResourceChanges {
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        environment_binding: String,
        documents: Vec<spike_core::profile::PolicyFileEdit>,
        ruleset_name: Option<String>,
    },
    PlanProfileImport {
        path: std::path::PathBuf,
    },
    PlanProfileTrash {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
        protected_paths: Vec<std::path::PathBuf>,
    },
    ValidateProfileTrashPlan {
        plan: crate::profile_file_management::ProfileTrashPlan,
        protected_paths: Vec<std::path::PathBuf>,
    },
    PlanProfileRename {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
        name: String,
        protected_paths: Vec<std::path::PathBuf>,
    },
    ValidateProfileRenamePlan {
        plan: crate::profile_rename::ProfileRenamePlan,
        protected_paths: Vec<std::path::PathBuf>,
    },
    PlanCachedProfileRename {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        #[serde(flatten)]
        request: crate::profile_section_preview::CachedProfileRenameRequest,
    },
    ValidateCachedProfileRenamePlan {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        plan: crate::profile_section_preview::CachedProfileRenamePlan,
        protected_paths: Vec<std::path::PathBuf>,
    },
    ValidateCachedProfileRenameResult {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        plan: crate::profile_section_preview::CachedProfileRenamePlan,
        identities: std::collections::BTreeMap<std::path::PathBuf, Option<[u64; 2]>>,
    },
    InspectUnusedTailscaleIdentities {
        state_dir: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        profiles: Vec<std::path::PathBuf>,
    },
    ReclaimUnusedTailscaleIdentities {
        state_dir: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        profiles: Vec<std::path::PathBuf>,
        plan: String,
    },
    LinkRenamedTailscaleIdentities {
        state_dir: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        from: std::path::PathBuf,
        to: std::path::PathBuf,
    },
    UnlinkRenamedTailscaleIdentities {
        state_dir: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        kept: std::path::PathBuf,
        dropped: std::path::PathBuf,
    },
    PlanFilePolicyRename {
        path: std::path::PathBuf,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
        name: String,
    },
    PlanCachedFileEntryRename {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        #[serde(flatten)]
        request: crate::profile_section_preview::CachedEntryRenameRequest,
    },
    PlanCachedFilePolicyDelete {
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        #[serde(flatten)]
        request: crate::profile_section_preview::CachedEntryDeleteRequest,
    },
    PlanFilePolicyDelete {
        path: String,
        source_path: String,
        line: usize,
        expected_raw_line: String,
    },
    PlanFileKeystoreRename {
        path: std::path::PathBuf,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
        name: String,
    },
    ValidateSectionEdit {
        original: String,
        source: String,
        section: String,
        arg: Option<String>,
    },
    DeleteNamedSection {
        source: String,
        section: String,
        name: String,
    },
    PreviewPolicyRename {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
    },
    RenamePolicy {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        #[serde(default)]
        allow_external_references: bool,
    },
    AddGroupEntry {
        source: String,
        name: String,
        definition: GroupDefinition,
    },
    DuplicateGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: GroupDefinition,
    },
    DeleteGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
    GroupSchema {},
    ParseGroup {
        body: String,
    },
    SerializeGroup {
        definition: GroupDefinition,
    },
    GroupMemberSelection {
        definition: GroupDefinition,
    },
    GroupNetworkConditions {
        definition: GroupDefinition,
    },
    ReplaceGroupNetworkConditions {
        definition: GroupDefinition,
        conditions: Vec<(String, String)>,
    },
    GroupEntries {
        source: String,
    },
    UpdateGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: GroupDefinition,
    },
    ProxySchema {},
    ImportShareLinks {
        text: String,
    },
    ProxyEditorPresentation {
        definition: ProxyDefinition,
    },
    ParseProxyHeaders {
        value: String,
    },
    SerializeProxyHeaders {
        headers: Vec<[String; 2]>,
    },
    ParseWebsocketHeaders {
        value: String,
    },
    SerializeWebsocketHeaders {
        headers: Vec<[String; 2]>,
    },
    ParseProxy {
        body: String,
    },
    SerializeProxy {
        definition: ProxyDefinition,
    },
    ProxyEntries {
        source: String,
    },
    UpdateProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: ProxyDefinition,
    },
    AddProxyEntry {
        source: String,
        name: String,
        definition: ProxyDefinition,
    },
    DuplicateProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: ProxyDefinition,
    },
    DeleteProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
}

fn cached_editor_request<F: std::future::Future<Output = Result<Value>>>(
    make_work: impl FnOnce() -> F + Send + 'static,
) -> Result<Value> {
    // Static editor reads can be called from an existing Tokio executor.
    std::thread::spawn(move || -> Result<Value> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(15), make_work())
                    .await
                    .context("Cached configuration preview timed out")?
            })
    })
    .join()
    .map_err(|_| anyhow!("Cached configuration preview failed"))?
}

pub fn request(source: &str) -> Result<Value> {
    ensure!(
        source.len() <= 64 * 1024 * 1024,
        "profile editor request is too large"
    );
    let request = serde_json::from_str::<Request>(source)?;
    // Full-document requests include the source, preconditions and replacement
    // data. Their parsers still enforce the 8 MiB document limit independently.
    let limit = match &request {
        Request::ResolveEditorKeystoreDraftSelections { .. }
        | Request::ReadEditorKeystoreDraft { .. }
        | Request::PlanEditorKeystoreDraftRename { .. }
        | Request::PreviewEditorKeystoreDraft { .. }
        | Request::PlanEditorProxyKeystoreEdit { .. } => 4 * 1024 * 1024,
        Request::PlanBoundNamedTunnelProxyEdit { .. }
        | Request::PlanBoundCopiedNamedTunnelProxyEdit { .. }
        | Request::PrepareCachedNamedTunnelCopySave { .. } => 64 * 1024 * 1024,
        Request::VerifyEditorProxyKeystoreEdit { .. }
        | Request::PlanCachedNamedTunnelProxyEdit { .. }
        | Request::PlanCachedCopiedNamedTunnelProxyEdit { .. }
        | Request::VerifyCachedNamedTunnelProxyEdit { .. }
        | Request::VerifyCachedNamedTunnelProxyEditPublication { .. }
        | Request::RebindCachedNamedTunnelProxySourcesAfterRollback { .. } => 64 * 1024 * 1024,
        Request::VerifyCachedProfileUnlink { .. }
        | Request::VerifyCachedProfileUnlinkPublication { .. } => 64 * 1024 * 1024,
        Request::VerifyNamedTunnelProxyEditSources { .. } => 64 * 1024 * 1024,
        Request::RebindNamedTunnelProxySourcesAfterRollback { .. } => 64 * 1024 * 1024,
        Request::PlanNamedTunnelProxyEdit { .. } => 64 * 1024 * 1024,
        Request::DomainSetEntries { .. }
        | Request::EditDomainSetEntry { .. }
        | Request::PlanDomainSetResourceEdit { .. }
        | Request::RulesetResourceEntries { .. }
        | Request::EditRulesetResourceEntry { .. }
        | Request::RulesetResourceDisabledEntries { .. }
        | Request::SetRulesetResourceEntryEnabled { .. }
        | Request::PlanRuleResourceEdit { .. }
        | Request::PlanNestedRuleResourceEdit { .. }
        | Request::PlanCachedRuleResourceEdit { .. }
        | Request::ValidateCachedRuleResourceChanges { .. }
        | Request::PlanRuleResourceSourceEdit { .. }
        | Request::PlanScriptSourceEdit { .. }
        | Request::PlanScriptSourceCopy { .. }
        | Request::WireguardEntries { .. }
        | Request::MtprotoEntries { .. }
        | Request::UpdateMtprotoSource { .. }
        | Request::ValidateMtprotoFile { .. }
        | Request::UpdateWireguardSource { .. }
        | Request::ValidateWireguardFile { .. }
        | Request::ValidateScriptSourceSyntax { .. }
        | Request::KeystoreEntries { .. }
        | Request::EditKeystoreEntry { .. }
        | Request::RewriteSourceConfiguration { .. }
        | Request::RewriteEntries { .. }
        | Request::EditRewriteEntry { .. }
        | Request::MitmSourceConfiguration { .. }
        | Request::MitmEntries { .. }
        | Request::UpdateMitmValues { .. }
        | Request::UpdateMitmEntryValues { .. }
        | Request::ModuleSourceInfo { .. }
        | Request::ScriptEntries { .. }
        | Request::UpdateScriptEntry { .. }
        | Request::AddScriptEntry { .. }
        | Request::DeleteScriptEntry { .. }
        | Request::MoveScriptEntry { .. }
        | Request::HostEntries { .. }
        | Request::UpdateHostEntry { .. }
        | Request::AddHostEntry { .. }
        | Request::DeleteHostEntry { .. }
        | Request::MoveHostEntry { .. }
        | Request::RuleEntries { .. }
        | Request::RulesetEntries { .. }
        | Request::EditRulesetEntry { .. }
        | Request::UpdateRuleEntry { .. }
        | Request::AddRuleEntry { .. }
        | Request::DeleteRuleEntry { .. }
        | Request::MoveRuleEntry { .. }
        | Request::RuleNotes { .. }
        | Request::SetRuleEntryEnabled { .. }
        | Request::GeneralEntries { .. }
        | Request::MigrateGeneralProxyListeners { .. }
        | Request::UpdateGeneralValues { .. }
        | Request::UpdateGeneralEntryValues { .. }
        | Request::ValidateGeneralValues { .. }
        | Request::LocalDocumentCopy { .. }
        | Request::LinkedDocumentSections { .. }
        | Request::LinkedDocumentCopy { .. }
        | Request::LinkedDocumentEditPlan { .. }
        | Request::ValidateDocumentEdit { .. }
        | Request::DocumentInfo { .. }
        | Request::ValidateSectionEdit { .. }
        | Request::DeleteNamedSection { .. }
        | Request::PreviewPolicyRename { .. }
        | Request::RenamePolicy { .. }
        | Request::AddGroupEntry { .. }
        | Request::DuplicateGroupEntry { .. }
        | Request::DeleteGroupEntry { .. }
        | Request::GroupEntries { .. }
        | Request::UpdateGroupEntry { .. }
        | Request::ProxyEntries { .. }
        | Request::UpdateProxyEntry { .. }
        | Request::AddProxyEntry { .. }
        | Request::DuplicateProxyEntry { .. }
        | Request::DeleteProxyEntry { .. }
        | Request::ValidateProfileRenamePlan { .. }
        | Request::ValidateCachedProfileRenamePlan { .. }
        | Request::ValidateCachedProfileRenameResult { .. } => 64 * 1024 * 1024,
        Request::KeystoreFormValues { .. }
        | Request::UpdateKeystoreFields { .. }
        | Request::ParseKeystoreDefinition { .. }
        | Request::SerializeKeystoreDefinition { .. } => 4 * 1024 * 1024,
        _ => 1024 * 1024,
    };
    ensure!(source.len() <= limit, "profile editor request is too large");
    match request {
        Request::DomainSetSchema {} => {
            let types: Vec<_> = ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"].into_iter().map(|name| json!({"name":name,"requires_value":true,"logical":false,"modifiers":[]})).collect();
            Ok(json!({"types": types, "flags": []}))
        }
        Request::SerializeDomainSet { definition } => Ok(
            json!({"body": spike_core::profile::serialize_domain_set_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::DomainSetEntries { source } => Ok(
            json!({"entries": spike_core::profile::domain_set_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditDomainSetEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_domain_set_entry(&source, mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::ReadDomainSetResource { request } => Ok(serde_json::to_value(
            crate::read_domain_set_resource(request)?,
        )?),
        Request::PlanDomainSetResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_domain_set_resource_edit(request)?,
        )?),
        Request::RulesetResourceEntries { source } => Ok(
            json!({"entries": spike_core::profile::ruleset_resource_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditRulesetResourceEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_ruleset_resource_entry(&source, mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::RulesetResourceDisabledEntries { source } => Ok(
            json!({"entries": spike_core::profile::ruleset_resource_disabled_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::SetRulesetResourceEntryEnabled {
            source,
            line,
            expected_raw_line,
            enabled,
        } => Ok(
            json!({"source": spike_core::profile::set_ruleset_resource_entry_enabled(&source, line, &expected_raw_line, enabled).map_err(|error| anyhow!(error))?}),
        ),
        Request::ReadRuleResource { request } => {
            Ok(serde_json::to_value(crate::read_rule_resource(request)?)?)
        }
        Request::PlanRuleResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_rule_resource_edit(request)?,
        )?),
        Request::ReadNestedRuleResource { request } => Ok(serde_json::to_value(
            crate::read_nested_rule_resource(request)?,
        )?),
        Request::PlanNestedRuleResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_nested_rule_resource_edit(request)?,
        )?),
        Request::ReadRuleResourceSources { request } => Ok(serde_json::to_value(
            crate::read_rule_resource_sources(request)?,
        )?),
        Request::PlanRuleResourceSourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_rule_resource_source_edit(request)?,
        )?),
        Request::ImportKeystoreFile {
            path,
            kind,
            password,
        } => Ok(serde_json::to_value(
            spike_core::runtime::import_keystore_file(&path, &kind, password)?,
        )?),
        Request::KeystoreFormValues { definition } => Ok(serde_json::to_value(
            spike_core::profile::keystore_form_values(&definition)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::UpdateKeystoreFields {
            definition,
            changes,
        } => Ok(serde_json::to_value(
            spike_core::profile::update_keystore_form_values(&definition, &changes)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::KeystoreEntries { source } => Ok(
            json!({"entries": spike_core::profile::keystore_profile_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::ParseKeystoreDefinition { body } => Ok(serde_json::to_value(
            spike_core::profile::parse_keystore_definition(&body)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeKeystoreDefinition { definition } => Ok(
            json!({"body": spike_core::profile::serialize_keystore_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditKeystoreEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_keystore_profile_entry(&source, &mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::RewriteFormSchema { section } => {
            Ok(json!({"fields": spike_core::runtime::rewrite_form_schema(&section)?}))
        }
        Request::NewRewriteForm { section } => Ok(serde_json::to_value(
            spike_core::runtime::new_rewrite_form_definition(&section)?,
        )?),
        Request::ParseRewriteForm { section, body } => Ok(serde_json::to_value(
            spike_core::runtime::parse_rewrite_form_definition(&section, &body)?,
        )?),
        Request::SerializeRewriteForm {
            section,
            definition,
        } => Ok(
            json!({"body": spike_core::runtime::serialize_rewrite_form_definition(&section, &definition)?}),
        ),
        Request::RewriteSourceConfiguration { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            Ok(
                json!({"enabled": spike_core::runtime::GeneralSettings::from_profile(&profile).http_rewrite_enabled}),
            )
        }
        Request::RewriteEntries {
            source,
            section,
            include_disabled,
        } => Ok(json!({"entries": if include_disabled {
            spike_core::runtime::rewrite_editor_entries_with_disabled(&source, &section)?
        } else {
            spike_core::runtime::rewrite_editor_entries(&source, &section)?
        }})),
        Request::ValidateRewriteBody { section, body } => {
            spike_core::runtime::validate_rewrite_editor_body(&section, &body)?;
            Ok(json!({"valid":true}))
        }
        Request::EditRewriteEntry {
            source,
            section,
            mutation,
        } => Ok(
            json!({"source": spike_core::runtime::edit_rewrite_editor_entry(&source, &section, &mutation)?}),
        ),
        Request::ScriptEditorEnvironment {
            mock_type,
            declaration,
        } => Ok(
            json!({"mock_json":serde_json::to_string_pretty(&spike_core::runtime::script_editor_mock_environment(&mock_type, declaration.as_deref())?)?}),
        ),
        Request::ReadScriptSource {
            path,
            source_path,
            line,
            expected_raw_line,
        } => Ok(serde_json::to_value(
            spike_core::runtime::read_script_source(&path, &source_path, line, &expected_raw_line)?,
        )?),
        Request::PlanScriptSourceEdit {
            path,
            source_path,
            line,
            expected_raw_line,
            expected_sha256,
            expected_script_path,
            content,
        } => Ok(serde_json::to_value(
            spike_core::runtime::plan_script_source_edit(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &expected_script_path,
                &expected_sha256,
                &content,
            )?,
        )?),
        Request::PlanScriptSourceCopy { request } => Ok(serde_json::to_value(
            spike_core::runtime::plan_script_source_copy(request)?,
        )?),
        Request::ValidateScriptSourceSyntax { content } => {
            spike_core::runtime::validate_script_source_syntax(&content)?;
            Ok(json!({"valid":true}))
        }
        Request::MitmSourceConfiguration { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            let settings = spike_core::profile::MitmProfileSettings::from_profile(&profile);
            let hosts = |value: Option<&str>| -> Vec<String> {
                value
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            Ok(json!({
                "settings": settings.as_ref(),
                "hostnames": hosts(settings.as_ref().and_then(|value| value.hostname.as_deref())),
                "disabled_hostnames": hosts(settings.as_ref().and_then(|value| value.hostname_disabled.as_deref())),
            }))
        }
        Request::FileMitmCaMaterial { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            ensure!(
                ["MITM", "Keystore"]
                    .iter()
                    .all(|name| profile.sections_named(name).all(|section| section
                        .entries
                        .iter()
                        .all(|entry| !matches!(
                            entry,
                            spike_core::profile::Entry::Include { .. }
                        )))),
                "CA source has unresolved or missing include content"
            );
            let configured = spike_core::profile::MitmProfileSettings::from_profile(&profile)
                .is_some_and(|settings| {
                    settings.ca_keystore_name.is_some() || settings.ca_p12.is_some()
                });
            let material = if configured {
                Some(spike_core::runtime::load_mitm_ca_material(&profile)?)
            } else {
                None
            };
            Ok(json!({"material": material}))
        }
        Request::GenerateMitmCa {} => {
            let material = spike_core::runtime::generate_mitm_ca()?;
            let certificate = spike_core::runtime::inspect_mitm_ca(&material)?;
            Ok(json!({"material": material, "certificate": certificate}))
        }
        Request::InspectMitmCa { material } => Ok(json!({
            "certificate": spike_core::runtime::inspect_mitm_ca(&material)?
        })),
        Request::TailscaleSchema {} => {
            Ok(json!({ "fields": spike_core::profile::TAILSCALE_EDITOR_KEYS }))
        }
        Request::TailscaleEntries { source, name } => Ok(json!({
            "entries": spike_core::profile::tailscale_profile_entries(&source, &name)
                .map_err(|_| anyhow!("Invalid Tailscale source declarations or section name"))?
        })),
        Request::UpdateTailscaleSource {
            source,
            name,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": crate::update_tailscale_editor_source(&source, &name, &changes, &declarations, fragment)?
        })),
        Request::ValidateTailscaleFile { path, name } => {
            crate::validate_tailscale_editor_file(std::path::Path::new(&path), &name)?;
            Ok(json!({ "valid": true }))
        }
        Request::DhcpSchema {} => Ok(json!({"fields": spike_core::profile::dhcp_editor_fields(),
            "notice": "DHCP settings are saved, but Spike does not run a DHCP service."})),
        Request::SnellServerSchema {} => Ok(
            json!({"fields": spike_core::profile::snell_server_editor_fields(),
            "notice": "Snell Server settings are saved, but Spike does not run a Snell server."}),
        ),
        Request::SsidSettingSchema {} => Ok(
            json!({"fields": spike_core::profile::ssid_setting_editor_fields(),
            "notice":"Subnet settings are saved, but Spike does not apply per-network overrides."}),
        ),
        Request::SsidSettingEntries { source } => Ok(
            json!({"entries": spike_core::profile::ssid_setting_profile_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::ParseSsidSetting { body } => Ok(serde_json::to_value(
            spike_core::profile::parse_ssid_setting_definition(&body)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeSsidSetting { definition } => Ok(
            json!({"body":spike_core::profile::serialize_ssid_setting_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::SsidSettingFormValues { definition } => {
            Ok(json!({"values":spike_core::profile::ssid_setting_form_values(&definition)}))
        }
        Request::UpdateSsidSettingForm {
            definition,
            changes,
        } => Ok(serde_json::to_value(
            spike_core::profile::update_ssid_setting_form_values(&definition, &changes)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::EditSsidSettingEntry { source, mutation } => Ok(
            json!({"source":spike_core::profile::edit_ssid_setting_profile_entry(&source, &mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::PonteSchema {} => Ok(json!({"fields": spike_core::profile::ponte_editor_fields(),
            "notice": "Ponte settings are saved, but Spike does not run Ponte or verify Full Cone UDP."})),
        Request::PonteEntries { source } => Ok(
            json!({"entries": spike_core::profile::ponte_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid Ponte source declarations"))?}),
        ),
        Request::UpdatePonteSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_ponte_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidatePonteFile { path } => {
            spike_core::profile::validate_ponte_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::SnellServerEntries { source } => Ok(
            json!({"entries": spike_core::profile::snell_server_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid Snell Server source declarations"))?}),
        ),
        Request::UpdateSnellServerSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_snell_server_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidateSnellServerFile { path } => {
            spike_core::profile::validate_snell_server_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::DhcpEntries { source } => Ok(
            json!({"entries": spike_core::profile::dhcp_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid DHCP source declarations"))?}),
        ),
        Request::UpdateDhcpSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_dhcp_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidateDhcpFile { path } => {
            spike_core::profile::validate_dhcp_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::TestingSchema {} => {
            Ok(json!({"fields": spike_core::profile::testing_editor_fields()}))
        }
        Request::TestingEntries { source } => Ok(json!({
            "entries": spike_core::profile::testing_profile_entries(&source)
                .map_err(|_| anyhow!("Invalid Testing source declarations"))?
        })),
        Request::UpdateTestingSource {
            source,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": spike_core::profile::update_testing_editor_source(&source, &changes, &declarations, fragment).map_err(|error| anyhow!(error))?
        })),
        Request::ValidateTestingFile { path } => {
            spike_core::profile::validate_testing_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid": true}))
        }
        Request::MtprotoSchema {} => Ok(json!({
            "fields": crate::MTPROTO_EDITOR_FIELDS
        })),
        Request::MtprotoEntries { source } => Ok(json!({
            "entries": spike_core::profile::mtproto_profile_entries(&source)
                .map_err(|_| anyhow!("Invalid MTProto source declarations"))?
        })),
        Request::UpdateMtprotoSource {
            source,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": crate::update_mtproto_editor_source(
                &source, &changes, &declarations, fragment
            )?
        })),
        Request::ValidateMtprotoFile { path } => {
            crate::validate_mtproto_editor_file(std::path::Path::new(&path))?;
            Ok(json!({"valid": true}))
        }
        Request::WireguardSchema {} => Ok(json!({
            "fields": spike_core::profile::WIREGUARD_EDITOR_KEYS,
            "peer_fields": [
                {"key":"public-key","kind":"string","sensitive":false,"required":true},
                {"key":"allowed-ips","kind":"string","sensitive":false,"required":true},
                {"key":"endpoint","kind":"string","sensitive":false,"required":true},
                {"key":"preshared-key","kind":"string","sensitive":true,"required":false},
                {"key":"keepalive","kind":"integer","sensitive":false,"required":false},
                {"key":"client-id","kind":"string","sensitive":false,"required":false}
            ]
        })),
        Request::WireguardEntries {
            source,
            name,
            fragment,
        } => Ok(json!({
            "entries": (if fragment { spike_core::profile::wireguard_fragment_entries(&source, &name) }
                else { spike_core::profile::wireguard_profile_entries(&source, &name) }).map_err(|error| anyhow!(error))?
        })),
        Request::WireguardBlocks {
            source,
            name,
            fragment,
        } => Ok(json!({
            "blocks": spike_core::profile::wireguard_editor_blocks(&source, &name, fragment).map_err(|error| anyhow!(error))?
        })),
        Request::ParseWireguardPeers { value } => Ok(json!({
            "peers": spike_core::runtime::parse_wireguard_editor_peers(&value)?
        })),
        Request::SerializeWireguardPeers { peers } => Ok(json!({
            "value": spike_core::runtime::serialize_wireguard_editor_peers(&peers)?
        })),
        Request::UpdateWireguardSource {
            source,
            name,
            changes,
            declarations,
            blocks,
            fragment,
        } => Ok(json!({
            "source": spike_core::runtime::update_wireguard_editor_draft(&source, &name,
                &changes, &declarations, &blocks, fragment)?
        })),
        Request::ValidateWireguardFile { path, name } => {
            spike_core::runtime::validate_wireguard_editor_file(
                std::path::Path::new(&path),
                &name,
            )?;
            Ok(json!({"valid": true}))
        }
        Request::MitmSchema {} => Ok(json!({ "fields": spike_core::profile::MITM_EDITOR_KEYS })),
        Request::MitmEntries { source } => {
            let entries = spike_core::profile::mitm_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateMitmValues { source, changes } => {
            let source = spike_core::profile::update_mitm_profile_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::UpdateMitmEntryValues { source, changes } => {
            let source = spike_core::profile::update_mitm_profile_entry_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ModuleSourceInfo { source } => Ok(serde_json::to_value(
            spike_core::profile::inspect_module_source(&source)?,
        )?),
        Request::ScriptEntries { source, section } => {
            ensure!(
                section
                    .as_ref()
                    .is_none_or(|section| matches!(section.as_str(), "Script" | "Scripting")),
                "unknown script section"
            );
            let mut entries = Vec::new();
            for entry in spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?
            {
                if section
                    .as_ref()
                    .is_some_and(|section| *section != entry.section)
                {
                    continue;
                }
                let inspection =
                    spike_core::runtime::inspect_script_declaration(&entry.definition.body);
                let mut value = serde_json::to_value(entry)?;
                value["inspection"] = inspection
                    .as_ref()
                    .map_or(Value::Null, |result| json!(result));
                value["error"] = inspection
                    .err()
                    .map_or(Value::Null, |error| json!(error.to_string()));
                entries.push(value);
            }
            Ok(json!({"entries":entries}))
        }
        Request::ScriptSchema {} => {
            let timeout = spike_core::runtime::SCRIPT_DEFAULT_TIMEOUT_SECS.to_string();
            let interval = spike_core::runtime::SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS.to_string();
            let max_body = spike_core::runtime::SCRIPT_DEFAULT_MAX_BODY.to_string();
            let fields = [
                ("script-path", "text", "", vec![], "active"),
                ("pattern", "text", "", vec![], "active"),
                ("cronexp", "text", "", vec![], "active"),
                ("event-name", "choice", "", vec!["network-changed", "notification", "engine-started", "profile-reloaded"], "active"),
                ("timeout", "number", timeout.as_str(), vec![], "active"),
                ("script-update-interval", "integer", interval.as_str(), vec![], "active"),
                ("argument", "text", "", vec![], "active"),
                ("requires-body", "boolean", "false", vec![], "active"),
                ("max-size", "integer", max_body.as_str(), vec![], "active"),
                ("binary-body-mode", "boolean", "false", vec![], "active"),
                ("full-header-mode", "boolean", "false", vec![], "active"),
                ("engine", "choice", "auto", vec!["auto", "jsc", "webview"], "preserved"),
                ("debug", "boolean", "false", vec![], "preserved"),
            ].into_iter().map(|(key, kind, default, choices, capability)| json!({"key":key,"kind":kind,"default_value":default,"choices":choices,"capability":capability})).collect::<Vec<_>>();
            Ok(
                json!({"types":["http-request","http-response","rule","dns","event","cron","generic"],"fields":fields}),
            )
        }
        Request::SerializeScript { definition } => Ok(
            json!({"body":spike_core::runtime::serialize_script_editor_definition(&definition)?}),
        ),
        Request::UpdateScriptEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let entries = spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            let entry = entries
                .iter()
                .find(|entry| entry.line == line && entry.raw_line == expected_raw_line)
                .ok_or_else(|| {
                    anyhow!("Script entry changed outside the editor; reopen the editor")
                })?;
            if entry.definition.name == name
                && ((definition.parameters.is_empty()
                    && definition.raw_body.as_deref() == Some(entry.definition.body.as_str()))
                    || spike_core::runtime::inspect_script_declaration(&entry.definition.body)
                        .is_ok_and(|info| info.definition == definition))
            {
                validate_profile_source_edit(&source, &source).map_err(|error| anyhow!(error))?;
                return Ok(json!({"source":source}));
            }
            let body = spike_core::runtime::serialize_script_editor_definition(&definition)?;
            Ok(
                json!({"source": spike_core::profile::update_script_profile_entry(&source,line,&expected_raw_line,&spike_core::profile::ScriptSourceDefinition {name,body}).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::AddScriptEntry {
            source,
            name,
            definition,
            section,
            before_line,
            expected_raw_line,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "script insertion requires both anchor line and raw line"
            );
            let body = spike_core::runtime::serialize_script_editor_definition(&definition)?;
            let entries = spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            ensure!(
                !entries
                    .iter()
                    .any(|entry| entry.definition.name.eq_ignore_ascii_case(&name)),
                "script name already exists in this source"
            );
            Ok(
                json!({"source": spike_core::profile::add_script_profile_entry(&source,&spike_core::profile::ScriptSourceDefinition {name,body},&section,before_line.zip(expected_raw_line.as_deref())).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::DeleteScriptEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({"source":spike_core::profile::delete_script_profile_entry(&source,line,&expected_raw_line).map_err(|error| anyhow!(error))?}),
        ),
        Request::MoveScriptEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({"source":spike_core::profile::move_script_profile_entry(&source,line,&expected_raw_line,direction).map_err(|error| anyhow!(error))?}),
        ),
        Request::HostEntries { source } => {
            let mut entries = Vec::new();
            for entry in spike_core::profile::host_profile_entries(&source)
                .map_err(|error| anyhow!(error))?
            {
                let kind = spike_core::runtime::inspect_host_mapping(
                    &entry.definition.name,
                    &entry.definition.value,
                );
                let resource_type = spike_core::profile::host_set_reference(&entry.definition.name)
                    .map(|(set_type, _)| set_type);
                let resource_type = resource_type.map_or(Value::Null, |set_type| json!(set_type));
                let mut value = serde_json::to_value(entry)?;
                value["resource_type"] = resource_type;
                value["kind"] = kind.as_ref().map_or(Value::Null, |kind| json!(kind));
                value["error"] = kind
                    .err()
                    .map_or(Value::Null, |error| json!(error.to_string()));
                entries.push(value);
            }
            Ok(json!({"entries": entries}))
        }
        Request::SerializeHost { definition } => {
            let kind =
                spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"body": spike_core::profile::serialize_host_definition(&definition).map_err(|error| anyhow!(error))?, "kind": kind}),
            )
        }
        Request::UpdateHostEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => {
            spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"source": spike_core::profile::update_host_profile_entry(&source, line, &expected_raw_line, &definition).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::AddHostEntry {
            source,
            definition,
            before_line,
            expected_raw_line,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "Host insertion requires both anchor line and raw line"
            );
            spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"source": spike_core::profile::add_host_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref())).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::DeleteHostEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({"source": spike_core::profile::delete_host_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))?}),
        ),
        Request::MoveHostEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({"source": spike_core::profile::move_host_profile_entry(&source, line, &expected_raw_line, direction).map_err(|error| anyhow!(error))?}),
        ),
        Request::RuleEntries { source } => Ok(
            json!({ "entries": spike_core::profile::rule_profile_entries(&source).map_err(|error| anyhow!(error))? }),
        ),
        Request::RulesetEntries { source, name } => Ok(json!({ "entries":
            spike_core::profile::ruleset_profile_entries(&source, &name).map_err(|error| anyhow!(error))? })),
        Request::RulesetSchema {} => {
            let types: Vec<_> = spike_core::profile::RULE_TYPES.iter().filter(|schema|
                !matches!(schema.arity, spike_core::profile::RuleArity::Final | spike_core::profile::RuleArity::PolicyOnly)
            ).map(|schema| json!({ "name": schema.name, "requires_value": true,
                "logical": matches!(schema.arity, spike_core::profile::RuleArity::Logical),
                "modifiers": schema.modifiers.iter().filter(|flag| !flag.eq_ignore_ascii_case("pre-matching")).collect::<Vec<_>>() })).collect();
            let flags: Vec<_> = spike_core::profile::FLAG_MODIFIERS
                .iter()
                .filter(|flag| {
                    !flag.eq_ignore_ascii_case("pre-matching")
                        && !flag.eq_ignore_ascii_case("dns-failed")
                })
                .collect();
            Ok(json!({ "types": types, "flags": flags }))
        }
        Request::SerializeRuleset { definition } => Ok(json!({ "body":
            spike_core::profile::serialize_ruleset_definition(&definition).map_err(|error| anyhow!(error))? })),
        Request::EditRulesetEntry {
            source,
            name,
            mutation,
        } => Ok(json!({ "source":
            spike_core::profile::edit_ruleset_profile_entry(&source, &name, &mutation).map_err(|error| anyhow!(error))? })),
        Request::ValidateRulesetFile {
            path,
            name,
            installed_dir,
        } => {
            spike_core::profile::validate_ruleset_file(&path, &name, installed_dir.as_deref())
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "valid": true }))
        }
        Request::RuleSchema {} => {
            let types: Vec<_> = spike_core::profile::RULE_TYPES.iter().map(|schema| json!({ "name": schema.name,
                "requires_value": !matches!(schema.arity, spike_core::profile::RuleArity::Final | spike_core::profile::RuleArity::PolicyOnly),
                "logical": matches!(schema.arity, spike_core::profile::RuleArity::Logical), "modifiers": schema.modifiers })).collect();
            Ok(json!({ "types": types, "flags": spike_core::profile::FLAG_MODIFIERS }))
        }
        Request::RuleModifiers { body } => Ok(
            json!({ "modifiers": spike_core::profile::parse_rule_modifiers(&body).map_err(|error| anyhow!(error))? }),
        ),
        Request::SerializeRule { definition } => Ok(
            json!({ "body": spike_core::profile::serialize_rule_definition(&definition).map_err(|error| anyhow!(error))? }),
        ),
        Request::UpdateRuleEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => Ok(
            json!({ "source": spike_core::profile::update_rule_profile_entry(&source, line, &expected_raw_line, &definition).map_err(|error| anyhow!(error))? }),
        ),
        Request::AddRuleEntry {
            source,
            definition,
            before_line,
            expected_raw_line,
            comment,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "rule insertion requires both anchor line and raw line"
            );
            Ok(
                json!({ "source": spike_core::profile::add_rule_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref()), comment.as_deref()).map_err(|error| anyhow!(error))? }),
            )
        }
        Request::DeleteRuleEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({ "source": spike_core::profile::delete_rule_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))? }),
        ),
        Request::MoveRuleEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({ "source": spike_core::profile::move_rule_profile_entry(&source, line, &expected_raw_line, direction).map_err(|error| anyhow!(error))? }),
        ),
        Request::RuleNotes { source } => Ok(
            json!({ "notes": spike_core::profile::rule_profile_notes(&source).map_err(|error| anyhow!(error))? }),
        ),
        Request::SetRuleEntryEnabled {
            source,
            line,
            expected_raw_line,
            enabled,
        } => Ok(
            json!({ "source": spike_core::profile::set_rule_profile_entry_enabled(&source, line, &expected_raw_line, enabled).map_err(|error| anyhow!(error))? }),
        ),
        Request::GeneralEntries { source } => {
            let entries = general_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::MigrateGeneralProxyListeners {
            source,
            mixed_port_override,
            startup_overrides,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            let source = crate::migrate_general_proxy_listeners_with_overrides_for_editor(
                &source, &overrides,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::GeneralProxyRemoteAccess {
            source,
            mixed_port_override,
            startup_overrides,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            Ok(serde_json::to_value(
                crate::preview_general_proxy_remote_access_with_overrides_for_editor(
                    &source, &overrides,
                )
                .map_err(|error| anyhow!(error))?,
            )?)
        }
        Request::SetGeneralProxyRemoteAccess {
            source,
            mixed_port_override,
            startup_overrides,
            enabled,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            Ok(
                json!({"source": crate::set_general_proxy_remote_access_with_overrides_for_editor(&source, &overrides, enabled).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::UpdateGeneralValues { source, changes } => {
            let source =
                update_general_profile_values(&source, &changes).map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ParseControllerAccess { value } => {
            let access = spike_core::runtime::ControllerAccess::parse(&value);
            ensure!(
                value.trim().is_empty() || access.is_some(),
                "invalid controller access configuration"
            );
            Ok(json!({ "access": access.map(|access| json!({
                "host": access.host, "port": access.port.to_string(),
                "password": access.password.unwrap_or_default()
            })) }))
        }
        Request::ProxyListenEntries { protocol, value } => Ok(json!({"addresses":
            spike_core::profile::proxy_listen_entries(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SerializeProxyListenEntries {
            protocol,
            baseline,
            addresses,
        } => Ok(json!({"value":
            spike_core::profile::serialize_proxy_listen_entries(protocol, &baseline, &addresses).map_err(|error| anyhow!(error))?})),
        Request::ProxyListenerFields { protocol, value } => Ok(json!({"listeners":
            spike_core::profile::proxy_listener_fields(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SerializeProxyListenerFields {
            protocol,
            baseline,
            listeners,
        } => Ok(json!({"value":
            spike_core::profile::serialize_proxy_listener_fields(protocol, &baseline, &listeners).map_err(|error| anyhow!(error))?})),
        Request::ProxyListenerRemoteAccess { protocol, value } => Ok(json!({"state":
            spike_core::profile::proxy_listener_remote_access(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SetProxyListenerRemoteAccess {
            protocol,
            baseline,
            enabled,
        } => Ok(json!({"value":
            spike_core::profile::set_proxy_listener_remote_access(protocol, &baseline, enabled).map_err(|error| anyhow!(error))?})),
        Request::SerializeControllerAccess {
            host,
            port,
            password,
        } => {
            let port = port
                .parse::<u16>()
                .map_err(|_| anyhow!("controller port must be between 1 and 65535"))?;
            ensure!(port != 0, "controller port must be between 1 and 65535");
            ensure!(
                !host.is_empty() && host == host.trim() && !host.contains(['@', '\r', '\n']),
                "invalid controller listen address"
            );
            ensure!(
                password == password.trim() && !password.contains(['@', '\r', '\n']),
                "controller password contains an unsupported separator"
            );
            let endpoint = format!("{host}:{port}");
            let value = if password.is_empty() {
                endpoint
            } else {
                format!("{password}@{endpoint}")
            };
            let parsed = spike_core::runtime::ControllerAccess::parse(&value)
                .ok_or_else(|| anyhow!("invalid controller access configuration"))?;
            ensure!(
                parsed.host == host
                    && parsed.port == port
                    && parsed.password.as_deref().unwrap_or_default() == password,
                "invalid controller access configuration"
            );
            // Reject values that the profile parser would reinterpret as comments or declarations.
            let entries = general_profile_entries(&format!("[General]\nhttp-api = {value}\n"))
                .map_err(|_| {
                    anyhow!("controller configuration cannot be represented on one profile line")
                })?;
            ensure!(
                entries.len() == 1 && entries[0].value == value && entries[0].requirement.is_none(),
                "controller configuration cannot be represented on one profile line"
            );
            Ok(json!({ "value": value }))
        }
        Request::GeneralServicePreview { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Service settings could not be previewed"))?;
            Ok(serde_json::to_value(crate::preview_general_services(
                &profile,
            ))?)
        }
        Request::GeneralSchema {} => {
            use spike_core::runtime::{CapabilityCategory, capability_inventory};
            let inventory = capability_inventory();
            let fields: Vec<_> = GENERAL_KEYS.iter().map(|spec| {
                let (kind, choices) = match spec.kind {
                    GeneralValueKind::Bool => ("bool", vec!["true", "false"]),
                    GeneralValueKind::Integer => ("integer", vec![]),
                    GeneralValueKind::String => ("string", vec![]),
                    GeneralValueKind::Enum(choices) => ("enum", choices.to_vec()),
                };
                let platform = match spec.platform {
                    GeneralPlatform::All => "all", GeneralPlatform::Ios => "ios", GeneralPlatform::Mac => "mac",
                };
                let capability = inventory.iter().find(|item| item.category == CapabilityCategory::GeneralKey && item.name == spec.name);
                json!({ "key": spec.name, "kind": kind, "choices": choices, "platform": platform,
                    "status": capability.map(|item| item.status), "reason": capability.map(|item| item.reason) })
            }).collect();
            Ok(json!({ "fields": fields }))
        }
        Request::UpdateGeneralEntryValues { source, changes } => {
            let source = update_general_profile_entry_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ValidateGeneralValues { values, source } => {
            if let Some(source) = source {
                let profile = parse_str(
                    &source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )?;
                for key in values.keys() {
                    let entries: Vec<_> = profile.sections.iter().filter(|section| section.name == "General")
                        .flat_map(|section| &section.entries).filter(|entry| matches!(entry,
                            spike_core::profile::Entry::KeyValue { key: existing, .. } if existing.eq_ignore_ascii_case(key))).collect();
                    ensure!(
                        entries.len() <= 1
                            && !entries.iter().any(|entry| matches!(
                                entry,
                                spike_core::profile::Entry::KeyValue {
                                    requirement: Some(_),
                                    ..
                                }
                            )),
                        "General key `{key}` has conditional or repeated declarations; edit these declarations in the text editor"
                    );
                }
            }
            for (key, value) in values {
                let spec = lookup_general_key(&key)
                    .ok_or_else(|| anyhow!("unknown General key `{key}`"))?;
                if !value.is_empty()
                    && let Some(error) = check_general_value(spec, &value)
                {
                    return Err(anyhow!(error));
                }
            }
            Ok(json!({ "valid": true }))
        }
        Request::NewDocument {} => Ok(json!({ "source": new_profile_source() })),
        Request::LocalDocumentCopy { source } => {
            let source = local_profile_copy(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::LinkedDocumentSections { source } => Ok(json!({
            "sections": spike_core::profile::linked_profile_sections(&source).map_err(|error| anyhow!(error))?
        })),
        Request::LinkedDocumentCopy {
            source,
            reference,
            sections,
            editable_sections,
        } => Ok(json!({
            "source": match editable_sections {
                Some(editable) => spike_core::profile::linked_profile_edit_copy(&source, &reference, &sections, &editable),
                None => spike_core::profile::linked_profile_copy(&source, &reference, &sections),
            }.map_err(|error| anyhow!(error))?
        })),
        Request::LinkedDocumentEditPlan {
            source,
            editable_sections,
        } => Ok(serde_json::to_value(
            spike_core::profile::linked_profile_edit_plan(&source, &editable_sections)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::LinkedManagedDocumentCopy {
            source,
            sections,
            editable_sections,
        } => Ok(json!({
            "source": spike_core::profile::linked_managed_profile_edit_copy(
                &source, &sections, &editable_sections,
            ).map_err(|error| anyhow!(error))?
        })),
        Request::ValidateDocumentEdit { original, source } => {
            validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "valid": true }))
        }
        Request::DeleteNamedSection {
            source,
            section,
            name,
        } => Ok(json!({
            "source": spike_core::profile::delete_named_profile_section(&source, &section, &name)
                .map_err(|error| anyhow!(error))?
        })),
        Request::ValidateSectionEdit {
            original,
            source,
            section,
            arg,
        } => {
            ensure!(
                matches!(
                    section.as_str(),
                    "General"
                        | "Proxy"
                        | "Proxy Group"
                        | "Rule"
                        | "Host"
                        | "Script"
                        | "Scripting"
                        | "MITM"
                        | "MTProto"
                        | "Testing"
                        | "DHCP"
                        | "Snell Server"
                        | "Ponte"
                        | "SSID Setting"
                        | "Keystore"
                        | "URL Rewrite"
                        | "IP Rewrite"
                        | "Header Rewrite"
                        | "Body Rewrite"
                        | "Map Local"
                        | "Port Forwarding"
                        | "WireGuard"
                        | "Tailscale"
                        | "Ruleset"
                ),
                "unknown editable section"
            );
            ensure!(
                matches!(section.as_str(), "WireGuard" | "Tailscale" | "Ruleset") || arg.is_none(),
                "Only named section edits accept a section name"
            );
            if section == "WireGuard" {
                spike_core::profile::wireguard_profile_entries(
                    "",
                    arg.as_deref()
                        .ok_or_else(|| anyhow!("WireGuard edits require a section name"))?,
                )
                .map_err(|error| anyhow!(error))?;
            }
            if section == "Tailscale" {
                spike_core::profile::tailscale_profile_entries(
                    "",
                    arg.as_deref()
                        .ok_or_else(|| anyhow!("Tailscale edits require a section name"))?,
                )
                .map_err(|_| anyhow!("Invalid Tailscale section name"))?;
            }
            if section == "Ruleset" {
                let name = arg
                    .as_deref()
                    .ok_or_else(|| anyhow!("Ruleset edits require a section name"))?;
                spike_core::profile::validate_ruleset_source_edit(&original, &source, name)
                    .map_err(|error| anyhow!(error))?;
                return Ok(json!({ "valid": true }));
            }
            let outside_section = |source: &str| -> Result<Value> {
                let profile = parse_str(
                    source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )?;
                let lines: Vec<_> = source.split_inclusive('\n').collect();
                let mut result = String::new();
                let first = profile
                    .sections
                    .first()
                    .map_or(lines.len(), |section| section.line - 1);
                result.extend(lines[..first].iter().copied());
                for (index, block) in profile.sections.iter().enumerate() {
                    if block.name == section && block.arg == arg {
                        continue;
                    }
                    let end = profile
                        .sections
                        .get(index + 1)
                        .map_or(lines.len(), |next| next.line - 1);
                    result.extend(lines[block.line - 1..end].iter().copied());
                }
                let metadata: Vec<_> = profile
                    .meta
                    .iter()
                    .map(|meta| (&meta.key, &meta.value))
                    .collect();
                Ok(json!({ "outside": result, "metadata": metadata }))
            };
            let before = outside_section(&original)?;
            let after = outside_section(&source)?;
            // Appending a first named section to a comment-only file may need
            // one newline to terminate its last physical line. Permit only
            // that delimiter, retaining all original bytes and metadata.
            let first_named_section_delimiter =
                matches!(section.as_str(), "WireGuard" | "Tailscale" | "Ruleset")
                    && before["outside"].as_str() == Some(original.as_str())
                    && !original.is_empty()
                    && !original.ends_with('\n')
                    && before["metadata"] == after["metadata"]
                    && after["outside"].as_str().is_some_and(|outside| {
                        outside == format!("{original}\n") || outside == format!("{original}\r\n")
                    });
            ensure!(
                before == after || first_named_section_delimiter,
                "section edit would change other sections or profile metadata"
            );
            if section == "Rule" {
                spike_core::profile::validate_rule_source_edit(&original, &source)
                    .map_err(|error| anyhow!(error))?;
            } else if section == "Testing" {
                spike_core::profile::validate_testing_source_edit(&original, &source)
                    .map_err(|_| anyhow!("Invalid Testing section edit"))?;
            } else if section == "DHCP" {
                spike_core::profile::update_dhcp_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "Snell Server" {
                spike_core::profile::update_snell_server_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "Ponte" {
                spike_core::profile::update_ponte_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "SSID Setting" {
                spike_core::profile::validate_ssid_setting_source_edit(&original, &source)
                    .map_err(|error| anyhow!(error))?;
            } else {
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            }
            Ok(json!({ "valid": true }))
        }
        Request::PlanFilePolicyDelete {
            path,
            source_path,
            line,
            expected_raw_line,
        } => Ok(serde_json::to_value(
            spike_core::profile::plan_file_policy_delete(
                std::path::Path::new(&path),
                std::path::Path::new(&source_path),
                line,
                &expected_raw_line,
            )
            .map_err(|error| anyhow!(error))?,
        )?),
        Request::PlanFilePolicyRename {
            path,
            source_path,
            line,
            expected_raw_line,
            name,
        } => {
            let result = spike_core::profile::plan_file_policy_rename(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &name,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::PlanCachedFileEntryRename {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::plan_cached_file_entry_rename(
                &cache_dir,
                installed_dir.as_deref(),
                &request,
            )
            .await
        }),
        Request::PlanCachedFilePolicyDelete {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::plan_cached_file_policy_delete(
                &cache_dir,
                installed_dir.as_deref(),
                &request,
            )
            .await
        }),
        Request::PlanFileKeystoreRename {
            path,
            source_path,
            line,
            expected_raw_line,
            name,
        } => {
            let result = spike_core::profile::plan_file_keystore_rename(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &name,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::PlanProfileTrash {
            directory,
            path,
            protected_paths,
        } => Ok(serde_json::to_value(
            crate::profile_file_management::plan_profile_trash(
                &directory,
                &path,
                &protected_paths,
            )?,
        )?),
        Request::ValidateProfileTrashPlan {
            plan,
            protected_paths,
        } => {
            crate::profile_file_management::validate_profile_trash_plan(&plan, &protected_paths)?;
            Ok(json!({"valid": true}))
        }
        Request::PlanProfileImport { path } => Ok(serde_json::to_value(
            spike_core::runtime::profile_import::plan_profile_import(&path)?,
        )?),
        Request::PlanProfileRename {
            directory,
            path,
            name,
            protected_paths,
        } => Ok(serde_json::to_value(
            crate::profile_rename::plan_profile_rename(&directory, &path, &name, &protected_paths)?,
        )?),
        Request::ValidateProfileRenamePlan {
            plan,
            protected_paths,
        } => {
            crate::profile_rename::validate_profile_rename_plan(&plan, &protected_paths)?;
            Ok(json!({"valid": true}))
        }
        Request::PlanCachedProfileRename {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_section_preview::plan_cached_profile_rename(
                    &cache_dir,
                    installed_dir.as_deref(),
                    &request,
                )
                .await?,
            )?)
        }),
        Request::ValidateCachedProfileRenamePlan {
            cache_dir,
            installed_dir,
            plan,
            protected_paths,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_profile_rename_plan(
                &cache_dir,
                installed_dir.as_deref(),
                &plan,
                &protected_paths,
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::ValidateCachedProfileRenameResult {
            cache_dir,
            installed_dir,
            plan,
            identities,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_profile_rename_result(
                &cache_dir,
                installed_dir.as_deref(),
                &plan,
                &identities,
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::InspectUnusedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            profiles,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::tailscale_identities::inspect_unused_tailscale_identities(
                    &state_dir,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &profiles,
                )
                .await?,
            )?)
        }),
        Request::ReclaimUnusedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            profiles,
            plan,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::tailscale_identities::reclaim_unused_tailscale_identities(
                    &state_dir,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &profiles,
                    &plan,
                )
                .await?,
            )?)
        }),
        Request::LinkRenamedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            from,
            to,
        } => cached_editor_request(move || async move {
            let count = crate::tailscale_identities::link_renamed_tailscale_identities(
                &state_dir,
                &cache_dir,
                installed_dir.as_deref(),
                &from,
                &to,
            )
            .await?;
            Ok(json!({"count": count}))
        }),
        Request::UnlinkRenamedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            kept,
            dropped,
        } => cached_editor_request(move || async move {
            let count = crate::tailscale_identities::unlink_renamed_tailscale_identities(
                &state_dir,
                &cache_dir,
                installed_dir.as_deref(),
                &kept,
                &dropped,
            )
            .await?;
            Ok(json!({"count": count}))
        }),
        Request::FilePolicyNames { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            Ok(
                json!({ "policies": profile.all_policy_names(), "policy_choices": profile.policy_editor_choices() }),
            )
        }
        Request::FileClientCertificateNames { ref path }
        | Request::FileSshPrivateKeyNames { ref path } => {
            let wanted = if matches!(request, Request::FileSshPrivateKeyNames { .. }) {
                spike_core::profile::KeystoreKind::OpensshPrivateKey
            } else {
                spike_core::profile::KeystoreKind::P12
            };
            let profile = spike_core::profile::parse_file(path, &ParseOptions::default())?;
            let source =
                spike_core::profile::profile_section_view_source(&profile, "Keystore", None, None)
                    .map_err(|error| anyhow!(error))?;
            let entries = spike_core::profile::keystore_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            let mut items = std::collections::BTreeMap::new();
            for entry in entries {
                let key = entry.name.to_ascii_lowercase();
                if let Some((previous, _)) = items.get(&key) {
                    ensure!(previous == &entry.name, "Keystore item name collision");
                }
                items.insert(key, (entry.name, entry.kind));
            }
            let names: Vec<_> = items
                .into_values()
                .filter_map(|(name, kind)| (kind == Some(wanted)).then_some(name))
                .collect();
            Ok(json!({ "names": names }))
        }
        Request::FileDnsScriptNames { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            Ok(json!({"names": spike_core::runtime::dns_script_names(&profile)}))
        }
        Request::NamedTunnelProxySources {
            profile_path,
            proxy_path,
            definition,
            installed_dir,
        } => Ok(serde_json::to_value(
            crate::named_tunnel_proxy_sources::read_named_tunnel_proxy_sources(
                &profile_path,
                &proxy_path,
                &definition,
                installed_dir.as_deref(),
            )?,
        )?),
        Request::RebindCachedNamedTunnelProxySourcesAfterRollback {
            envelope,
            restored,
            proxy_path,
            definition,
            expected_binding,
            runtime_reloaded,
        } => cached_editor_request(move || async move {
            let result = if runtime_reloaded {
                crate::profile_section_preview::rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
                        &envelope, &restored, &proxy_path, &definition, &expected_binding).await?
            } else {
                crate::profile_section_preview::rebind_cached_named_tunnel_proxy_sources_after_rollback(
                        &envelope, &restored, &proxy_path, &definition, &expected_binding).await?
            };
            Ok(serde_json::to_value(result)?)
        }),
        Request::CachedNamedTunnelProxySources {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
            expected_binding,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_section_preview::read_cached_named_tunnel_proxy_sources(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &definition,
                    expected_binding.as_deref(),
                )
                .await?,
            )?)
        }),
        Request::PlanCachedProfileUnlink {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_unlink_transaction::plan_cached_profile_unlink(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &section,
                    expected_binding.as_deref(),
                )
                .await?,
            )?)
        }),
        Request::PrepareCachedProfileSectionUnlink {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            use crate::profile_unlink_transaction as graph;
            match graph::prepare_cached_profile_section_unlink(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                expected_binding.as_deref(),
            )
            .await?
            {
                graph::CachedProfileSectionUnlinkPreparation::Inline(plan) => {
                    Ok(json!({"kind":"inline","inline":plan}))
                }
                graph::CachedProfileSectionUnlinkPreparation::Graph(plan) => {
                    Ok(json!({"kind":"graph","graph":section_graph::retain(*plan)?}))
                }
            }
        }),
        Request::PrepareCachedProfileSectionGraph {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            section_graph::retain(
                crate::profile_unlink_transaction::prepare_cached_profile_section_graph(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &section,
                    expected_binding.as_deref(),
                )
                .await?,
            )
        }),
        Request::VerifyCachedProfileSectionGraph {
            id,
            published,
            restored,
            cache_handoff,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Section graph phase is ambiguous"
            );
            ensure!(
                !cache_handoff || published.is_some(),
                "Cache handoff requires published identities"
            );
            let prepared = section_graph::get(id)?;
            cached_editor_request(move || async move {
                use crate::profile_unlink_transaction as graph;
                if let Some(restored) = restored {
                    graph::verify_section_graph_restoration(&prepared, &restored).await
                } else if let Some(published) = published {
                    if cache_handoff {
                        graph::verify_section_graph_cache_handoff(&prepared, &published).await
                    } else {
                        graph::verify_section_graph_publication(&prepared, &published).await
                    }
                } else {
                    graph::verify_cached_profile_section_graph(&prepared).await?;
                    Ok(json!({"valid":true}))
                }
            })
        }
        Request::ReleaseCachedProfileSectionGraph { id } => section_graph::release(id),
        Request::PrepareCachedNamedTunnelCopyGraph {
            path,
            cache_dir,
            installed_dir,
            section,
            new_name,
            expected_binding,
        } => {
            cached_editor_request(move || async move {
                named_tunnel_copy::retain(crate::profile_unlink_transaction::prepare_cached_named_tunnel_copy_graph_sources(
                    &path, &cache_dir, installed_dir.as_deref(), &section, &new_name, expected_binding.as_deref(),
                ).await?)
            })
        }
        Request::PreviewCachedNamedTunnelCopyKeystore {
            id,
            draft,
            keystore,
        } => {
            let sources = named_tunnel_copy::sources(id)?;
            cached_editor_request(move || async move {
                let preview = sources.plan_node_keystore_draft(*draft, &keystore).await?;
                Ok(json!({"shared_references":preview.shared_references}))
            })
        }
        Request::PrepareCachedNamedTunnelCopySave {
            id,
            draft,
            keystore,
            acknowledge_shared_keystore,
        } => {
            let sources = named_tunnel_copy::sources(id)?;
            cached_editor_request(move || async move {
                let prepared = if let Some(keystore) = keystore {
                    sources
                        .clone()
                        .prepare_node_keystore_save(*draft, &keystore, acknowledge_shared_keystore)
                        .await?
                } else {
                    sources.clone().prepare_node_save(*draft).await?
                };
                named_tunnel_copy::freeze(id, &sources, prepared)
            })
        }
        Request::PrepareNamedTunnelProxyCopy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            use crate::profile_unlink_transaction::{
                NamedTunnelProxyCopyDraft, prepare_named_tunnel_proxy_copy,
            };
            match prepare_named_tunnel_proxy_copy(
                &path,
                &proxy_path,
                &cache_dir,
                installed_dir.as_deref(),
                definition,
            )
            .await?
            {
                NamedTunnelProxyCopyDraft::Inline(draft) => {
                    Ok(json!({"kind":"inline","draft":draft}))
                }
                NamedTunnelProxyCopyDraft::Graph(draft) => {
                    let mut result = json!({"kind":"graph","definition":draft.definition,"sources":draft.sources});
                    result["graph"] = named_tunnel_copy::retain(draft.graph)?;
                    Ok(result)
                }
            }
        }),
        Request::PrepareCopiedNamedTunnelProxyGraph {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            let draft = crate::profile_unlink_transaction::prepare_copied_named_tunnel_proxy_graph(
                &path,
                &proxy_path,
                &cache_dir,
                installed_dir.as_deref(),
                definition,
            )
            .await?;
            let mut result = json!({"definition":draft.definition,"sources":draft.sources});
            result["graph"] = named_tunnel_copy::retain(draft.graph)?;
            Ok(result)
        }),
        Request::VerifyCachedNamedTunnelCopySave {
            id,
            published,
            restored,
            cache_handoff,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Copied tunnel save phase is ambiguous"
            );
            let prepared = named_tunnel_copy::save(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(restored) = &restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(published) = &published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                prepared.verify_loaded(phase, cache_handoff).await
            })
        }
        Request::RebindNamedTunnelCopyAfterRollback {
            id,
            proxy_path,
            definition,
            restored,
            cache_handoff,
        } => {
            let previous = named_tunnel_copy::save(id)?;
            cached_editor_request(move || async move {
                let (sources, fresh) = previous
                    .rebind_after_rollback(&restored, &proxy_path, &definition, cache_handoff)
                    .await?;
                let result = serde_json::to_value(sources)?;
                named_tunnel_copy::rebind(id, &previous, fresh)?;
                Ok(result)
            })
        }
        Request::ReleaseCachedNamedTunnelCopy { id } => named_tunnel_copy::release(id),
        Request::PrepareCachedProfileGraphCopy {
            path,
            target,
            cache_dir,
            installed_dir,
            expected_binding,
            sections,
        } => cached_editor_request(move || async move {
            graph_copy::retain(
                crate::profile_unlink_transaction::prepare_cached_linked_graph_copy(
                    &path,
                    &target,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &sections,
                    expected_binding.as_deref(),
                )
                .await?,
            )
        }),
        Request::VerifyCachedProfileGraphCopy {
            id,
            published,
            restored,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Graph copy phase is ambiguous"
            );
            let prepared = graph_copy::get(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(ref restored) = restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(ref published) = published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                let binding = crate::profile_unlink_transaction::verify_cached_profile_graph_copy(
                    &prepared, phase,
                )
                .await?;
                Ok(json!({"valid":true,"binding":binding}))
            })
        }
        Request::ReleaseCachedProfileGraphCopy { id } => graph_copy::release(id),
        Request::PrepareCachedManagedProfileGraph { request, target } => {
            cached_editor_request(move || async move {
                managed_graph::retain(
                    crate::profile_unlink_transaction::prepare_cached_managed_profile_graph(
                        &request, &target,
                    )
                    .await?,
                )
            })
        }
        Request::CommitCachedManagedProfileGraph {
            id,
            published,
            checkpoint,
        } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared
                    .lock()
                    .await
                    .commit(&published, checkpoint.as_deref())
                    .await
            })
        }
        #[cfg(any(unix, windows))]
        Request::SaveCachedManagedProfileGraphCheckpoint {
            id,
            path,
            published,
            creating,
            publishing,
            restoring,
        } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared
                    .lock()
                    .await
                    .save_checkpoint(&path, published.as_deref(), creating, publishing, restoring)
                    .await
            })
        }
        #[cfg(any(unix, windows))]
        Request::RestoreCachedManagedProfileGraphCheckpoint { path, kind } => {
            cached_editor_request(move || async move { managed_graph::restore(&path, kind).await })
        }
        #[cfg(any(unix, windows))]
        Request::BeginCachedManagedProfileGraphCheckpointRollback {
            path,
            kind,
            restoring,
        } => cached_editor_request(move || async move {
            crate::profile_unlink_transaction::begin_managed_graph_checkpoint_rollback(
                &path, kind, &restoring,
            )?;
            managed_graph::restore(&restoring, managed_graph::CheckpointKind::Restoring).await
        }),
        #[cfg(any(unix, windows))]
        Request::VerifyCachedManagedProfileGraphRollback { id } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared.lock().await.verify_rollback_complete()
            })
        }
        Request::VerifyCachedManagedProfileGraph {
            id,
            published,
            restored,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Managed graph phase is ambiguous"
            );
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(ref restored) = restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(ref published) = published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                prepared.lock().await.verify(phase).await
            })
        }
        Request::ReleaseCachedManagedProfileGraph { id } => managed_graph::release(id),
        Request::VerifyCachedProfileUnlink {
            plan,
            published_identity,
        } => cached_editor_request(move || async move {
            crate::profile_unlink_transaction::verify_cached_profile_unlink(
                &plan,
                published_identity,
            )
            .await
        }),
        Request::VerifyCachedProfileUnlinkPublication {
            plan,
            published_identity,
        } => cached_editor_request(move || async move {
            crate::profile_unlink_transaction::verify_cached_profile_unlink_publication(
                &plan,
                published_identity,
            )
            .await
        }),
        Request::ResolveEditorKeystoreDraftSelections {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
            since_step,
            values,
        } => cached_editor_request(move || async move {
            let sources = crate::profile_section_preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            Ok(
                json!({"values": sources.resolve_keystore_draft_selections(&keystore, since_step, values).await?}),
            )
        }),
        Request::ReadEditorKeystoreDraft {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
        } => cached_editor_request(move || async move {
            let sources = crate::profile_section_preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            sources.read_keystore_draft(&keystore).await
        }),
        Request::PlanEditorKeystoreDraftRename {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            source_path,
            line,
            expected_raw_line,
            name,
            keystore,
        } => cached_editor_request(move || async move {
            if let Some(keystore) = keystore {
                let sources = crate::profile_section_preview::EditorTestSources::load(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    Some(&expected_binding),
                )
                .await?;
                let mut result = serde_json::to_value(
                    sources
                        .plan_keystore_draft_rename(
                            &keystore,
                            &source_path,
                            line,
                            &expected_raw_line,
                            &name,
                        )
                        .await?,
                )?;
                result["namespace_binding"] = sources.binding().into();
                ensure!(
                    serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
                    "Keystore draft rename result exceeds the size limit"
                );
                Ok(result)
            } else {
                crate::profile_section_preview::plan_cached_file_entry_rename(
                    &cache_dir,
                    installed_dir.as_deref(),
                    &crate::profile_section_preview::CachedEntryRenameRequest {
                        path,
                        source_path,
                        line,
                        expected_raw_line,
                        name,
                        keystore: true,
                        expected_binding: Some(expected_binding),
                    },
                )
                .await
            }
        }),
        Request::PreviewEditorKeystoreDraft {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
        } => cached_editor_request(move || async move {
            let sources = crate::profile_section_preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
            )
            .await?;
            sources.preview_keystore_draft(keystore.as_deref()).await
        }),
        Request::PlanEditorProxyKeystoreEdit {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            node,
            keystore,
            acknowledge_shared_references,
        } => cached_editor_request(move || async move {
            let sources = crate::profile_section_preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            Ok(serde_json::to_value(
                sources
                    .plan_proxy_keystore_edit(*node, &keystore, acknowledge_shared_references)
                    .await?,
            )?)
        }),
        Request::VerifyEditorProxyKeystoreEdit {
            plan,
            published,
            restored,
            runtime_reloaded,
        } => cached_editor_request(move || async move {
            use crate::profile_source_edit::ProfileSourceEditPhase;
            ensure!(
                !(published.is_some() && restored.is_some()),
                "Publication and restoration records are mutually exclusive"
            );
            let phase = if let Some(restored) = &restored {
                ProfileSourceEditPhase::Restored(restored)
            } else if let Some(published) = &published {
                ProfileSourceEditPhase::Published(published)
            } else {
                ProfileSourceEditPhase::Original
            };
            crate::profile_section_preview::verify_editor_proxy_keystore_edit(
                &plan,
                phase,
                runtime_reloaded,
            )
            .await
        }),
        Request::PlanCachedNamedTunnelProxyEdit {
            cache_dir,
            expected_namespace_binding,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_section_preview::plan_cached_named_tunnel_proxy_edit(
                    &cache_dir,
                    &expected_namespace_binding,
                    request,
                )
                .await?,
            )?)
        }),
        Request::PlanCachedCopiedNamedTunnelProxyEdit {
            cache_dir,
            expected_namespace_binding,
            original_name,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_section_preview::plan_cached_copied_named_tunnel_proxy_edit(
                    &cache_dir,
                    &expected_namespace_binding,
                    request,
                    &original_name,
                )
                .await?,
            )?)
        }),
        Request::VerifyCachedNamedTunnelProxyEdit {
            envelope,
            published,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::verify_cached_named_tunnel_proxy_edit(
                &envelope,
                published.as_deref(),
            )
            .await
        }),
        Request::CachedNamedTunnelProxyContext {
            path,
            cache_dir,
            installed_dir,
            definition,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::read_cached_named_tunnel_proxy_context(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &definition,
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::VerifyCachedNamedTunnelProxyEditPublication {
            envelope,
            published,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::verify_cached_named_tunnel_proxy_edit_publication(
                &envelope, &published,
            )
            .await
        }),
        Request::PlanBoundCopiedNamedTunnelProxyEdit {
            original_name,
            request,
        } => Ok(serde_json::to_value(
            crate::named_tunnel_proxy_sources::plan_bound_copied_named_tunnel_proxy_edit(
                request,
                &original_name,
            )?,
        )?),
        Request::PlanBoundNamedTunnelProxyEdit { request } => Ok(serde_json::to_value(
            crate::named_tunnel_proxy_sources::plan_bound_named_tunnel_proxy_edit(request)?,
        )?),
        Request::PlanNamedTunnelProxyEdit { request } => Ok(serde_json::to_value(
            crate::named_tunnel_proxy_editor::plan_named_tunnel_proxy_edit(request)?,
        )?),
        Request::VerifyNamedTunnelProxyEditSources { plan, published } => {
            crate::named_tunnel_proxy_sources::verify_named_tunnel_proxy_edit_sources(
                &plan,
                published.as_deref(),
            )?;
            Ok(json!({"valid": true}))
        }
        Request::RebindNamedTunnelProxySourcesAfterRollback {
            profile_path,
            proxy_path,
            definition,
            installed_dir,
            plan,
            restored,
            expected_binding,
        } => Ok(serde_json::to_value(
            crate::named_tunnel_proxy_sources::rebind_named_tunnel_proxy_sources_after_rollback(
                &profile_path,
                &proxy_path,
                &definition,
                installed_dir.as_deref(),
                &plan,
                &restored,
                &expected_binding,
            )?,
        )?),
        Request::FileSectionSources { path, section, arg } => Ok(serde_json::to_value(
            spike_core::profile::profile_section_source_catalog(&path, &section, arg.as_deref())
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::CachedSectionView {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::read_cached_section_view(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::CachedRuleResource {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            declaration,
        } => cached_editor_request(move || async move {
            serde_json::to_value(
                crate::profile_section_preview::read_cached_rule_resource(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &expected_binding,
                    &declaration,
                )
                .await?,
            )
            .context("serialize rule resource")
        }),
        Request::CachedLocalRuleResource {
            cache_dir,
            installed_dir,
            expected_binding,
            namespace_binding,
            resource,
        } => cached_editor_request(move || async move {
            serde_json::to_value(
                crate::profile_section_preview::read_cached_resolved_local_rule_resource(
                    &cache_dir,
                    installed_dir.as_deref(),
                    expected_binding.as_deref(),
                    namespace_binding.as_deref(),
                    &resource,
                )
                .await?,
            )
            .context("serialize rule resource")
        }),
        Request::CachedEditableRuleResource {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request.declaration.installed_dir.clone_from(&installed_dir);
            crate::profile_section_preview::read_cached_editable_rule_resource(
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
                &request,
            )
            .await
        }),
        Request::CachedRuleResourceSources {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request.declaration.installed_dir.clone_from(&installed_dir);
            crate::profile_section_preview::read_cached_rule_resource_sources(
                &cache_dir,
                installed_dir.as_deref(),
                &expected_binding,
                &request,
            )
            .await
        }),
        Request::PlanCachedRuleResourceEdit {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request
                .navigation
                .declaration
                .installed_dir
                .clone_from(&installed_dir);
            crate::profile_section_preview::plan_cached_rule_resource_edit(
                &cache_dir,
                installed_dir.as_deref(),
                &expected_binding,
                &request,
            )
            .await
        }),
        Request::ValidateCachedRuleResourceChanges {
            path,
            cache_dir,
            installed_dir,
            environment_binding,
            documents,
            ruleset_name,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_rule_resource_changes(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &environment_binding,
                &documents,
                ruleset_name.as_deref(),
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::CachedSourceDocument {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            source_id,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::read_cached_source_document(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                &source_id,
                &expected_binding,
            )
            .await
        }),
        Request::PrepareCopiedNamedTunnelProxy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::named_tunnel_proxy_sources::prepare_copied_named_tunnel_proxy(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    definition,
                )
                .await?,
            )?)
        }),
        Request::PrepareNewNamedTunnelProxy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::profile_section_preview::prepare_new_named_tunnel_proxy(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    definition,
                )
                .await?,
            )?)
        }),
        Request::CachedNamedSectionNames {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::read_cached_named_section_names(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::FileSectionSource { path, section, arg } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            let source = spike_core::profile::profile_section_view_source(
                &profile,
                &section,
                arg.as_deref(),
                None,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::InitializeManagedLinkedDocument {
            original_path,
            original_source,
            candidate_path,
            sections,
            editable_sections,
            cache_dir,
            installed_dir,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::initialize_managed_linked_document(
                &original_path,
                &original_source,
                &candidate_path,
                &sections,
                &editable_sections,
                &cache_dir,
                installed_dir.as_deref(),
            )
            .await
        }),
        Request::PrepareCachedManagedLinkedCopy { request } => {
            cached_editor_request(move || async move {
                Box::pin(
                    crate::profile_unlink_transaction::prepare_cached_managed_linked_copy(&request),
                )
                .await
            })
        }
        Request::InitializeBoundManagedLinkedDocument {
            request,
            candidate_path,
            candidate_identity,
        } => cached_editor_request(move || async move {
            Box::pin(
                crate::profile_unlink_transaction::initialize_bound_managed_linked_document(
                    &request,
                    &candidate_path,
                    candidate_identity,
                ),
            )
            .await
        }),
        Request::PrepareCachedLinkedCopy {
            path,
            cache_dir,
            installed_dir,
            sections,
            expected_binding,
        } => cached_editor_request(move || async move {
            Box::pin(
                crate::profile_unlink_transaction::prepare_cached_linked_copy(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &sections,
                    &expected_binding,
                ),
            )
            .await
        }),
        Request::RuleResourceErrorIds {
            path,
            cache_dir,
            installed_dir,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::rule_resource_error_ids(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedDocument {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_document(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedDocumentEdit {
            path,
            cache_dir,
            installed_dir,
            edited_paths,
            expected_guard,
            allowed_error_ids,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_document_edit(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &edited_paths,
                expected_guard.as_deref(),
                allowed_error_ids.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedSection {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::profile_section_preview::validate_cached_section(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::FileEditorNamespaceInfo {
            path,
            installed_dir,
        } => crate::profile_section_preview::file_editor_namespace_info(
            &path,
            installed_dir.as_deref(),
        ),
        Request::FileErrors { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            let errors = crate::profile_section_preview::document_errors(&profile);
            Ok(json!({ "errors": errors }))
        }
        Request::DocumentInfo { source } => {
            let managed = spike_core::profile::profile_source_metadata(&source)
                .map_err(|error| anyhow!(error))?
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
            let profile = match parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            ) {
                Ok(profile) => profile,
                Err(error) => {
                    let line = error.line();
                    return Ok(
                        json!({ "managed": managed, "sections": [], "syntax_valid": false, "syntax_error_line": line }),
                    );
                }
            };
            let sections: Vec<_> = profile.sections.iter().map(|section| {
                let includes: Vec<_> = section.entries.iter().filter_map(|entry| {
                    if let spike_core::profile::Entry::Include { paths, .. } = entry {
                        Some(paths.iter().map(String::as_str))
                    } else { None }
                }).flatten().collect();
                let local_declarations = section.entries.iter().filter(|entry| matches!(entry,
                    spike_core::profile::Entry::KeyValue { .. }
                    | spike_core::profile::Entry::Named { .. }
                    | spike_core::profile::Entry::List { .. }
                )).count();
                json!({ "name": section.name, "arg": section.arg, "includes": includes, "local_declarations": local_declarations })
            }).collect();
            Ok(
                json!({ "managed": managed, "sections": sections, "syntax_valid": true, "syntax_error_line": null }),
            )
        }
        Request::PreviewPolicyRename {
            source,
            line,
            expected_raw_line,
            name,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::RenamePolicy {
            source,
            line,
            expected_raw_line,
            name,
            allow_external_references,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            ensure!(
                !result.external_references || allow_external_references || result.source == source,
                "renaming requires acknowledgement that external documents and scripts are not updated"
            );
            Ok(serde_json::to_value(result)?)
        }
        Request::AddGroupEntry {
            source,
            name,
            definition,
        } => Ok(json!({
            "source": add_group_profile_entry(&source, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DuplicateGroupEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => Ok(json!({
            "source": duplicate_group_profile_entry(&source, line, &expected_raw_line, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DeleteGroupEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(json!({
            "source": delete_group_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupSchema {} => Ok(json!({
            "creation_types": GROUP_TYPES.iter().filter(|schema| !matches!(schema.name, "ssid" | "url"))
                .map(|schema| schema.name).collect::<Vec<_>>(),
            "types": GROUP_TYPES.iter().map(|schema| json!({
                "name": schema.name,
                "parameters": schema.params,
                "editor_parameters": group_editor_parameters(schema.name, schema.params),
                "primary_parameters": group_editor_primary_parameters(schema.name),
                "requires_member": schema.requires_member,
            })).collect::<Vec<_>>(),
            "common_parameters": COMMON_GROUP_PARAMS,
            "parameter_defaults": {"update-interval": DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS.to_string()},
            "parameter_choices": (["include-all-proxies", "hidden", "no-alert", "evaluate-before-use", "persistent"]
                .into_iter().map(|key| (key, ["true", "false"]))
                .collect::<std::collections::BTreeMap<_, _>>()),
        })),
        Request::ParseGroup { body } => Ok(serde_json::to_value(
            parse_group_definition(&body).map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeGroup { definition } => Ok(json!({
            "body": serialize_group_definition(&definition).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupNetworkConditions { definition } => {
            Ok(serde_json::to_value(group_network_conditions(&definition))?)
        }
        Request::ReplaceGroupNetworkConditions {
            definition,
            conditions,
        } => Ok(serde_json::to_value(
            replace_group_network_conditions(&definition, &conditions)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::GroupMemberSelection { definition } => {
            let body = serialize_group_definition(&definition).map_err(|error| anyhow!(error))?;
            let parsed = parse_group_body(&body).map_err(|error| anyhow!(error))?;
            let schema = lookup_group_type(&parsed.type_name)
                .ok_or_else(|| anyhow!("unknown group type"))?;
            let parameter = |key: &str| {
                parsed
                    .params
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, value)| value.as_str())
            };
            let included = parameter("include-all-proxies").is_some_and(|value| {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1"
                )
            });
            let external = parameter("policy-path").is_some_and(|value| !value.is_empty());
            let groups = parameter("include-other-group")
                .is_some_and(|value| value.split(',').any(|name| !name.trim().is_empty()));
            Ok(
                json!({"can_continue": !schema.requires_member || !parsed.members.is_empty()
                || included || external || groups}),
            )
        }
        Request::GroupEntries { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            Ok(json!({
                "entries": group_profile_entries(&source).map_err(|error| anyhow!(error))?,
                "policies": profile.all_policy_names(),
            }))
        }
        Request::UpdateGroupEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => Ok(json!({
            "source": update_group_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?,
        })),
        Request::ImportShareLinks { text } => Ok(json!({
            "imports": spike_core::runtime::import_share_links(&text),
        })),
        Request::ProxySchema {} => Ok(json!({
            "types": PROXY_TYPES.iter().map(|schema| {
                let presentation = spike_core::profile::proxy_editor_presentation(&ProxyDefinition {
                    protocol: schema.name.into(), server: None, port: None,
                    positional: Vec::new(), parameters: Vec::new(),
                }).expect("registered proxy protocol");
                json!({
                "name": schema.name,
                "layout": match schema.layout {
                    ProxyLayout::ServerPort => "server_port",
                    ProxyLayout::ParamsOnly => "params_only",
                    ProxyLayout::TypeOnly => "type_only",
                },
                "required_parameters": schema.required_params,
                "optional_parameters": schema.optional_params,
                "supports_udp_flag": schema.supports_udp_flag,
                "editor_parameters": presentation.editor_parameters,
                "advanced_editor_parameters": presentation.advanced_editor_parameters,
                "parameter_choices": presentation.parameter_choices,
                "refresh_parameters": presentation.refresh_parameters,
                "repeatable_parameters": presentation.repeatable_parameters,
                "default_values": presentation.default_values,
                "optional_credentials": presentation.optional_credentials,
            })}).collect::<Vec<_>>(),
            "common_parameters": COMMON_PROXY_PARAMS,
            "credential_parameters": ["username", "password"],
            "parameter_choices": PROXY_TYPES.iter()
                .flat_map(|schema| schema.required_params.iter().chain(schema.optional_params.iter()))
                .chain(COMMON_PROXY_PARAMS.iter())
                .filter_map(|key| proxy_parameter_choices(key).map(|choices| (*key, choices)))
                .collect::<std::collections::BTreeMap<_, _>>(),
        })),
        Request::ProxyEditorPresentation { definition } => {
            let presentation = spike_core::profile::proxy_editor_presentation(&definition)
                .ok_or_else(|| anyhow!("Unknown proxy protocol"))?;
            Ok(serde_json::to_value(presentation)?)
        }
        Request::ParseWebsocketHeaders { value } => {
            let headers =
                spike_core::profile::parse_websocket_headers(&value).map_err(anyhow::Error::msg)?;
            Ok(json!({"headers": headers}))
        }
        Request::SerializeWebsocketHeaders { headers } => {
            let value = spike_core::profile::serialize_websocket_headers(&headers)
                .map_err(anyhow::Error::msg)?;
            Ok(json!({"value": value}))
        }
        Request::ParseProxyHeaders { value } => {
            let headers = spike_core::runtime::parse_proxy_headers(&value)?;
            Ok(
                json!({"headers": headers.into_iter().map(|header| [header.name, header.value]).collect::<Vec<_>>()}),
            )
        }
        Request::SerializeProxyHeaders { headers } => {
            let headers = headers
                .into_iter()
                .map(|[name, value]| spike_core::runtime::ProxyHeader { name, value })
                .collect::<Vec<_>>();
            Ok(json!({"value": spike_core::runtime::serialize_proxy_headers(&headers)?}))
        }
        Request::ParseProxy { body } => {
            let definition = parse_proxy_definition(&body).map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(definition)?)
        }
        Request::SerializeProxy { definition } => {
            let body = serialize_proxy_definition(&definition).map_err(|error| anyhow!(error))?;
            Ok(json!({ "body": body }))
        }
        Request::ProxyEntries { source } => {
            let entries = proxy_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateProxyEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => {
            let source = update_proxy_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::AddProxyEntry {
            source,
            name,
            definition,
        } => {
            let source = add_proxy_profile_entry(&source, &name, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DuplicateProxyEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let source = duplicate_proxy_profile_entry(
                &source,
                line,
                &expected_raw_line,
                &name,
                &definition,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DeleteProxyEntry {
            source,
            line,
            expected_raw_line,
        } => {
            let source = delete_proxy_profile_entry(&source, line, &expected_raw_line)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rule_resource_error_ids_request_returns_only_opaque_diagnostics() {
        use serde_json::json;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-rule-errors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory);
        let root = fixture.0.join("Root.conf");
        std::fs::write(&root, "[Rule]\nRULE-SET,Missing,DIRECT\nFINAL,DIRECT\n").unwrap();
        let input = json!({"command": "rule_resource_error_ids", "path": root, "cache_dir": fixture.0.join("cache")});
        let response = super::request(&input.to_string()).unwrap();
        assert_eq!(response.as_object().unwrap().len(), 1);
        let ids = response["error_ids"].as_array().unwrap();
        assert!(!ids.is_empty());
        assert!(
            ids.iter()
                .all(|id| id.as_str().is_some_and(|id| id.len() == 64))
        );
    }

    #[test]
    fn named_section_deletion_is_source_only_and_keeps_other_blocks() {
        use serde_json::json;
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            let source = format!(
                "#!name=Example\r\n[{section} Selected]\r\n#!include missing.conf #!MACOS-ONLY\r\n[{section} Other]\r\n# keep\r\n"
            );
            let input = json!({"command": "delete_named_section", "source": source, "section": section, "name": "Selected"});
            assert_eq!(
                super::request(&input.to_string()).unwrap()["source"],
                format!("#!name=Example\r\n[{section} Other]\r\n# keep\r\n")
            );
            let missing = json!({"command": "delete_named_section", "source": source, "section": section, "name": "Missing"});
            assert!(super::request(&missing.to_string()).is_err());
        }
    }

    #[test]
    fn ordered_keystore_draft_requests_plan_read_and_compose_without_writes() {
        use super::request;
        use serde_json::json;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-keystore-steps-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory.canonicalize().unwrap());
        let path = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let source = "[Proxy]\r\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\r\nOther = ssh,other.example.test,22,username=mock-user,private-key=Key\r\n[Keystore]\r\nKey = type=openssh-private-key,base64=bW9jaw==\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        std::fs::write(&path, source).unwrap();
        let binding = request(
            &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache})
                .to_string(),
        )
        .unwrap()["binding"]
            .clone();
        let entry = spike_core::profile::keystore_profile_entries(source)
            .unwrap()
            .remove(0);
        let mut rename = json!({"command":"plan_editor_keystore_draft_rename","path":path,"cache_dir":cache,"expected_binding":binding,
            "source_path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"NewKey"});
        let first = request(&rename.to_string()).unwrap();
        assert_eq!(first["namespace_binding"], binding);
        assert_eq!(first["declarations_changed"], 1);
        assert_eq!(first["references_changed"], 2);
        let mut draft = json!({"expected_binding":binding,"sources":[],"steps":[{
            "kind":"rename","path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"NewKey"}]});
        let read = |draft: &serde_json::Value| {
            request(
                &json!({"command":"read_editor_keystore_draft","path":path,"cache_dir":cache,
            "expected_binding":binding,"keystore":draft})
                .to_string(),
            )
        };
        let candidate = read(&draft).unwrap();
        assert_eq!(candidate["namespace_binding"], binding);
        assert!(candidate["source"].as_str().unwrap().contains("NewKey"));
        assert_eq!(candidate["documents"][0]["original"], source);
        let entry = spike_core::profile::keystore_profile_entries(
            candidate["documents"][0]["source"].as_str().unwrap(),
        )
        .unwrap()
        .remove(0);
        assert_eq!(entry.name, "NewKey");
        rename["keystore"] = draft.clone();
        rename["line"] = entry.line.into();
        rename["expected_raw_line"] = entry.raw_line.clone().into();
        rename["name"] = "FinalKey".into();
        let second = request(&rename.to_string()).unwrap();
        assert_eq!(second["references_changed"], 2);
        assert_eq!(
            second["documents"][0]["original"],
            candidate["documents"][0]["source"]
        );
        draft["steps"].as_array_mut().unwrap().push(json!({"kind":"rename","path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"FinalKey"}));
        let candidate = read(&draft).unwrap();
        let entry = spike_core::profile::keystore_profile_entries(
            candidate["documents"][0]["source"].as_str().unwrap(),
        )
        .unwrap()
        .remove(0);
        draft["steps"].as_array_mut().unwrap().push(json!({"kind":"mutation","path":path,"mutation":{
            "operation":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}}}));
        let resolve = |cursor: usize, values: serde_json::Value| {
            request(
                &json!({
            "command":"resolve_editor_keystore_draft_selections","path":path,"cache_dir":cache,
            "expected_binding":binding,"keystore":draft,"since_step":cursor,"values":values})
                .to_string(),
            )
        };
        assert_eq!(
            resolve(0, json!([" KEY ", "NewKey", "Unknown", "", null])).unwrap()["values"],
            json!(["FinalKey", "FinalKey", "Unknown", "", null])
        );
        assert_eq!(
            resolve(1, json!(["Key", "NEWKEY"])).unwrap()["values"],
            json!(["Key", "FinalKey"])
        );
        assert!(resolve(4, json!([])).is_err());
        let candidate = read(&draft).unwrap();
        assert!(
            candidate["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("bW9jay1uZXc=")
        );
        let node = spike_core::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        let combined = request(&json!({"command":"plan_editor_proxy_keystore_edit","path":path,"cache_dir":cache,"expected_binding":binding,
            "node":{"kind":"proxy","proxy_path":path,"mutation":{"kind":"update","line":node.line,"expected_raw_line":node.raw_line,"definition":node.definition}},
            "keystore":draft,"acknowledge_shared_references":true}).to_string()).unwrap();
        assert!(
            combined["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("private-key=FinalKey")
        );
        let choices = request(&json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,"expected_binding":binding,"keystore":draft}).to_string()).unwrap();
        assert_eq!(choices["private_key_names"], json!(["FinalKey"]));
        assert!(!choices.to_string().contains("bW9jay1uZXc="));
        rename["expected_raw_line"] = "stale".into();
        assert!(request(&rename.to_string()).is_err());
        draft["expected_binding"] = "stale".into();
        assert!(read(&draft).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
    }

    #[cfg(unix)]
    #[test]
    fn combined_node_keystore_requests_bind_preview_confirmation_and_restore() {
        use super::request;
        use serde_json::json;
        use std::os::unix::fs::MetadataExt;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-combined-save-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory.canonicalize().unwrap());
        let path = fixture.0.join("Root.conf");
        let cache = fixture.0.join("cache");
        let source = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\nOther = ssh,other.example.test,22,username=mock-user,private-key=Key\n[Keystore]\nKey = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, source).unwrap();
        let binding = request(&json!({"command":"validate_cached_document_edit","path":path,"cache_dir":cache,"edited_paths":[]}).to_string()).unwrap()["binding"].clone();
        let node = spike_core::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        let key = spike_core::profile::keystore_profile_entries(source)
            .unwrap()
            .remove(0);
        let mut input = json!({"command":"plan_editor_proxy_keystore_edit","path":path,"cache_dir":cache,"expected_binding":binding,
            "node":{"kind":"proxy","proxy_path":path,"mutation":{"kind":"update","line":node.line,"expected_raw_line":node.raw_line,"definition":node.definition}},
            "keystore":{"expected_binding":binding,"sources":[{"path":path,"original":source,"mutations":[{"operation":"update","line":key.line,"expected_raw_line":key.raw_line,"definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}}]}]}});
        let choices = request(
            &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,
            "expected_binding":binding})
            .to_string(),
        )
        .unwrap();
        assert_eq!(choices["private_key_names"], json!(["Key"]));
        assert_eq!(choices["client_certificate_names"], json!([]));
        assert_eq!(choices["binding"], binding);
        let mut candidate = input["keystore"].clone();
        candidate["sources"][0]["mutations"].as_array_mut().unwrap().push(json!({
            "operation":"add","name":"DraftCA","definition":{"parameters":[["type","p12"],["base64","bW9jaw=="]]}}));
        let choices = request(
            &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,
            "expected_binding":binding,"keystore":candidate})
            .to_string(),
        )
        .unwrap();
        assert_eq!(choices["client_certificate_names"], json!(["DraftCA"]));
        assert!(!choices.to_string().contains("bW9jaw=="));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let preview = request(&input.to_string()).unwrap();
        assert_eq!(preview["shared_references"][0]["owner_name"], "Other");
        assert_eq!(preview["shared_references"].as_array().unwrap().len(), 1);
        let metadata = serde_json::to_string(&preview["shared_references"]).unwrap();
        assert!(!metadata.contains("bW9jay1uZXc="));
        assert!(
            request(
                &json!({"command":"verify_editor_proxy_keystore_edit","plan":preview}).to_string()
            )
            .is_err()
        );
        input["acknowledge_shared_references"] = json!(true);
        let plan = request(&input.to_string()).unwrap();
        request(&json!({"command":"verify_editor_proxy_keystore_edit","plan":plan}).to_string())
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let document = &plan["documents"][0];
        let stage = fixture.0.join("publication.tmp");
        std::fs::write(&stage, document["source"].as_str().unwrap()).unwrap();
        std::fs::rename(&stage, &path).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let published = json!([{"path":path,"identity":[metadata.dev(),metadata.ino()]}]);
        let verify = json!({"command":"verify_editor_proxy_keystore_edit","plan":plan,"published":published});
        request(&verify.to_string()).unwrap();
        let mut invalid = verify.clone();
        invalid["restored"] = published.clone();
        assert!(request(&invalid.to_string()).is_err());
        invalid.as_object_mut().unwrap().remove("restored");
        invalid["published"] = json!([]);
        assert!(request(&invalid.to_string()).is_err());
        std::fs::write(&stage, source).unwrap();
        std::fs::rename(&stage, &path).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let restored = json!([{"path":path,"identity":[metadata.dev(),metadata.ino()]}]);
        let checked = request(
            &json!({"command":"verify_editor_proxy_keystore_edit","plan":plan,"restored":restored})
                .to_string(),
        )
        .unwrap();
        input["expected_binding"] = checked["binding"].clone();
        input["keystore"]["expected_binding"] = checked["binding"].clone();
        let retry = request(&input.to_string()).unwrap();
        request(&json!({"command":"verify_editor_proxy_keystore_edit","plan":retry}).to_string())
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        input["keystore"]["expected_binding"] = json!("stale");
        assert!(request(&input.to_string()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cached_unlink_requests_bind_publication_and_reject_stale_dependencies() {
        use serde_json::json;
        use std::os::unix::fs::MetadataExt;

        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-unlink-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory.canonicalize().unwrap());
        let path = fixture.0.join("Linked.conf");
        let upstream = fixture.0.join("Original.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir(&cache).unwrap();
        let source = "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
        let original = format!(
            "[Proxy]\n# keep annotation {}\nOne = direct #!MACOS-ONLY\n",
            "x".repeat(1024 * 1024)
        );
        std::fs::write(&path, source).unwrap();
        std::fs::write(&upstream, &original).unwrap();
        let input = json!({"command":"plan_cached_profile_unlink", "path":path,
            "cache_dir":cache, "section":{"name":"Proxy","arg":null}});
        let plan = super::request(&input.to_string()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let candidate = plan["document"]["source"].as_str().unwrap();
        assert!(candidate.contains("# keep annotation"));
        assert!(candidate.contains("#!MACOS-ONLY"));
        assert!(!candidate.contains("#!include"));
        let verify = json!({"command":"verify_cached_profile_unlink", "plan":plan});
        assert!(verify.to_string().len() > 1024 * 1024);
        let checked = super::request(&verify.to_string()).unwrap();
        assert_eq!(checked["valid"], true);
        assert_eq!(checked["binding"], plan["namespace_binding"]);
        let mut stale = input.clone();
        stale["expected_binding"] = json!("stale-binding");
        assert!(super::request(&stale.to_string()).is_err());
        let mut unknown = verify.clone();
        unknown["plan"]["extra"] = json!(true);
        assert!(super::request(&unknown.to_string()).is_err());
        let mut altered = verify.clone();
        altered["plan"]["document"]["source"] = json!("[Proxy]\nOne = reject\n");
        assert!(super::request(&altered.to_string()).is_err());
        let temporary = fixture.0.join("Publication.conf");
        std::fs::write(&temporary, candidate).unwrap();
        std::fs::rename(&temporary, &path).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let identity = [metadata.dev(), metadata.ino()];
        let published = json!({"command":"verify_cached_profile_unlink", "plan":plan,
            "published_identity":identity});
        assert_eq!(
            super::request(&published.to_string()).unwrap()["valid"],
            true
        );
        assert!(super::request(&verify.to_string()).is_err());
        let publication = json!({"command":"verify_cached_profile_unlink_publication",
            "plan":plan, "published_identity":identity});
        assert_eq!(
            super::request(&publication.to_string()).unwrap()["valid"],
            true
        );
        let missing_identity =
            json!({"command":"verify_cached_profile_unlink_publication", "plan":plan});
        assert!(super::request(&missing_identity.to_string()).is_err());
        let wrong_identity = json!({"command":"verify_cached_profile_unlink_publication",
            "plan":plan, "published_identity":[0,0]});
        assert!(super::request(&wrong_identity.to_string()).is_err());
        assert_eq!(std::fs::read_to_string(&upstream).unwrap(), original);
        std::fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
        assert!(super::request(&published.to_string()).is_err());
        assert!(super::request(&publication.to_string()).is_err());
    }

    #[test]
    fn copy_preparation_selects_inline_or_graph_from_source_structure() {
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-copy-selection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory.canonicalize().unwrap());
        let path = fixture.0.join("Example.conf");
        let child = fixture.0.join("Child.dconf");
        let cache = fixture.0.join("cache");
        for (section, protocol) in [("Tailscale", "tailscale"), ("WireGuard", "wireguard")] {
            for conditional in [false, true] {
                let directive = if conditional {
                    " //!REQUIREMENT CORE_VERSION<0"
                } else {
                    ""
                };
                let source = format!(
                    "[{section} shared]\n#!include Child.dconf{directive}\n[Proxy]\nOriginal = {protocol}, section-name=shared\n"
                );
                std::fs::write(&path, &source).unwrap();
                std::fs::write(&child, format!("[{section} shared]\nmtu = 1280\n")).unwrap();
                let definition = spike_core::profile::proxy_profile_entries(&source)
                    .unwrap()
                    .remove(0)
                    .definition
                    .unwrap();
                let prepared = super::request(
                    &json!({"command":"prepare_named_tunnel_proxy_copy",
                    "path":path,"proxy_path":path,"cache_dir":cache,"definition":definition})
                    .to_string(),
                )
                .unwrap();
                assert_eq!(
                    prepared["kind"],
                    if conditional { "graph" } else { "inline" }
                );
                if conditional {
                    assert!(
                        prepared["graph"]["document"]["source"]
                            .as_str()
                            .unwrap()
                            .contains("//!REQUIREMENT CORE_VERSION<0")
                    );
                    super::request(&json!({"command":"release_cached_named_tunnel_copy","id":prepared["graph"]["id"]}).to_string()).unwrap();
                } else {
                    assert_eq!(prepared["draft"]["original_name"], "shared");
                }
                assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
                assert!(!cache.exists());
            }
        }
        let module = fixture.0.join("Example.sgmodule");
        std::fs::write(&module, "[WireGuard shared]\n#!include Child.dconf\n").unwrap();
        std::fs::write(&child, "[WireGuard shared]\nmtu = %APPEND% 1400\n").unwrap();
        let source = "[WireGuard shared]\nmtu = 1280\n[Module]\nOverlay = Example.sgmodule\n[Proxy]\nOriginal = wireguard, section-name=shared\n";
        std::fs::write(&path, source).unwrap();
        let definition = spike_core::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0)
            .definition
            .unwrap();
        let input = json!({"command":"prepare_named_tunnel_proxy_copy",
            "path":path,"proxy_path":path,"cache_dir":cache,"definition":definition});
        let inline_base = super::request(&input.to_string()).unwrap();
        assert_eq!(inline_base["kind"], "graph");
        assert_eq!(
            inline_base["graph"]["creations"].as_array().unwrap().len(),
            2
        );
        super::request(
            &json!({"command":"release_cached_named_tunnel_copy","id":inline_base["graph"]["id"]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let base = fixture.0.join("Base.dconf");
        std::fs::write(&base, "[WireGuard shared]\nmtu = 1280\n").unwrap();
        let source = "[WireGuard shared]\n#!include Base.dconf\n[Module]\nOverlay = Example.sgmodule\n[Proxy]\nOriginal = wireguard, section-name=shared\n";
        std::fs::write(&path, source).unwrap();
        let prepared = super::request(&input.to_string()).unwrap();
        assert_eq!(prepared["kind"], "graph");
        assert!(
            prepared["graph"]["creations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|document| document["path"].as_str().unwrap().ends_with(".sgmodule"))
        );
        super::request(
            &json!({"command":"release_cached_named_tunnel_copy","id":prepared["graph"]["id"]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn independent_copy_requests_bind_the_original_node_and_reject_client_seed_text() {
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-copy-ffi-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let fixture = Cleanup(directory.canonicalize().unwrap());
        let path = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let source = "[WireGuard shared]\r\nmtu = 1280 # keep\r\n[Proxy]\r\nOriginal = wireguard, section-name=shared";
        std::fs::write(&path, source).unwrap();
        let entry = spike_core::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        let prepared = super::request(
            &serde_json::json!({"command":"prepare_copied_named_tunnel_proxy",
            "path":path,"proxy_path":path,"cache_dir":cache,"definition":entry.definition})
            .to_string(),
        )
        .unwrap();
        let definition = prepared["draft"]["definition"].clone();
        let mut input = serde_json::json!({"command":"plan_bound_copied_named_tunnel_proxy_edit",
            "original_name":prepared["original_name"], "request": {
                "profile_path":path,"proxy_path":path,"expected_binding":prepared["draft"]["sources"]["binding"],
                "mutation":{"kind":"duplicate","line":entry.line,"expected_raw_line":entry.raw_line,
                    "name":"Independent","definition":definition}, "tunnel_sources":[] }});
        let plan = super::request(&input.to_string()).unwrap();
        assert_eq!(plan["documents"][0]["original"], source);
        assert!(
            plan["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("[WireGuard WireGuard]")
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
        let cached = super::request(
            &serde_json::json!({
                "command":"cached_named_tunnel_proxy_sources", "path":path, "proxy_path":path,
                "cache_dir":cache, "definition":definition,
            })
            .to_string(),
        )
        .unwrap();
        let mut cached_request = input["request"].clone();
        cached_request["expected_binding"] = cached["sources"]["binding"].clone();
        let cached_plan = super::request(&serde_json::json!({
            "command":"plan_cached_copied_named_tunnel_proxy_edit", "cache_dir":cache,
            "expected_namespace_binding":cached["namespace_binding"], "original_name":prepared["original_name"],
            "request":cached_request,
        }).to_string()).unwrap();
        assert_eq!(cached_plan["plan"]["documents"], plan["documents"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
        input["request"]["source"] = serde_json::json!("[General]\nallow-lan=true\n");
        assert!(super::request(&input.to_string()).is_err());
        input["request"].as_object_mut().unwrap().remove("source");
        input["request"]["mutation"]["expected_raw_line"] = serde_json::json!("Original = DIRECT");
        assert!(super::request(&input.to_string()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn new_named_tunnel_drafts_allocate_without_writes_and_bind_all_sources() {
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-new-tunnel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(directory.join("modules")).unwrap();
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let cache = directory.join("cache");
        let modules = directory.join("modules");
        let source = "[Proxy]\n[Tailscale tailscale]\nauth-key = mock-secret\n[Tailscale Tailscale 2]\nauth-key = mock-secret\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, source).unwrap();
        std::fs::write(
            modules.join("Feature.sgmodule"),
            "[WireGuard wireguard]\nprivate-key = mock-secret\n",
        )
        .unwrap();
        let input = |protocol: &str, parameters: serde_json::Value| {
            serde_json::json!({
            "command":"prepare_new_named_tunnel_proxy", "path":path, "proxy_path":path,
            "cache_dir":cache, "installed_dir":modules,
            "definition":{"protocol":protocol,"server":null,"port":null,"positional":[],"parameters":parameters}
        }).to_string()
        };
        let prepared = super::request(&input(
            "Tailscale",
            serde_json::json!([["test-url", "https://example.test/"]]),
        ))
        .unwrap();
        assert_eq!(
            prepared["definition"]["parameters"],
            serde_json::json!([
                ["test-url", "https://example.test/"],
                ["section-name", "Tailscale 3"]
            ])
        );
        assert_eq!(prepared["cached_sources"]["sources"]["name"], "Tailscale 3");
        assert!(
            !prepared["cached_sources"]["namespace_binding"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        let wireguard = super::request(&input("WireGuard", serde_json::json!([]))).unwrap();
        assert_eq!(
            wireguard["definition"]["parameters"],
            serde_json::json!([["section-name", "WireGuard 2"]])
        );
        assert!(
            super::request(&input(
                "Tailscale",
                serde_json::json!([["SECTION-NAME", ""]])
            ))
            .is_err()
        );
        assert!(super::request(&input("http", serde_json::json!([]))).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
        std::fs::write(
            &path,
            source.replacen(
                "[Proxy]\n",
                "[Proxy]\nExisting = Tailscale,section-name=Tailscale 3\n",
                1,
            ),
        )
        .unwrap();
        let missing_reference = super::request(&input("Tailscale", serde_json::json!([]))).unwrap();
        assert_eq!(
            missing_reference["definition"]["parameters"],
            serde_json::json!([["section-name", "Tailscale 4"]])
        );
        assert_eq!(
            missing_reference["cached_sources"]["sources"]["shared_nodes"],
            serde_json::json!([])
        );
        std::fs::write(
            &path,
            "[Proxy]\n#!include https://nodes.example.test/list\n",
        )
        .unwrap();
        assert!(super::request(&input("Tailscale", serde_json::json!([]))).is_err());
        assert!(!cache.exists());
        std::fs::write(&path, "[Proxy]\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let local = super::request(&input("Tailscale", serde_json::json!([]))).unwrap();
        assert_eq!(local["sources"]["name"], "Tailscale");
        assert!(local["cached_sources"].is_null());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn named_tunnel_proxy_source_requests_bind_disk_and_reject_old_snapshots() {
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-tunnel-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let cleanup = Cleanup(directory.canonicalize().unwrap());
        let path = cleanup.0.join("Example.conf");
        let source = "[Tailscale test]\nauth-key = mock-secret\nmtu = 1280\n[Proxy]\nExample = Tailscale, section-name=test\n";
        std::fs::write(&path, source).unwrap();
        let entry = spike_core::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        let snapshot = super::request(
            &serde_json::json!({"command":"named_tunnel_proxy_sources",
            "profile_path":path,"proxy_path":path,"definition":entry.definition})
            .to_string(),
        )
        .unwrap();
        assert_eq!(snapshot["references_complete"], true);
        assert_eq!(snapshot["proxy_read_only"], false);
        assert_eq!(snapshot["shared_nodes"].as_array().unwrap().len(), 1);
        let input = serde_json::json!({"command":"plan_bound_named_tunnel_proxy_edit",
            "profile_path":path,"proxy_path":path,"expected_binding":snapshot["binding"],
            "mutation":{"kind":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":entry.definition},
            "tunnel_sources":[{"path":path,"section":"Tailscale","name":"test","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[]}]});
        let plan = super::request(&input.to_string()).unwrap();
        assert!(
            plan["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("mtu = 1300\n")
        );
        assert!(!plan["fingerprints"].as_array().unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let verify =
            serde_json::json!({"command":"verify_named_tunnel_proxy_edit_sources", "plan":plan});
        assert_eq!(super::request(&verify.to_string()).unwrap()["valid"], true);
        let cache = cleanup.0.join("cache");
        std::fs::create_dir(&cache).unwrap();
        let context = super::request(
            &serde_json::json!({"command":"cached_named_tunnel_proxy_context",
            "path":path,"cache_dir":cache,"definition":entry.definition})
            .to_string(),
        )
        .unwrap();
        assert_eq!(context["references_complete"], true);
        assert_eq!(context["shared_nodes"][0]["name"], "Example");
        assert_eq!(context["tunnel_view"]["kind"], "cached");
        let cached_request = serde_json::json!({"command":"cached_named_tunnel_proxy_context",
            "path":path,"cache_dir":cache,"definition":entry.definition,
            "expected_binding":context["namespace_binding"]});
        super::request(&cached_request.to_string()).unwrap();
        let cached_sources = super::request(
            &serde_json::json!({
                "command":"cached_named_tunnel_proxy_sources", "path":path, "proxy_path":path,
                "cache_dir":cache, "definition":entry.definition,
                "expected_binding":context["namespace_binding"]
            })
            .to_string(),
        )
        .unwrap();
        let mut cached_draft = input.clone();
        assert_eq!(
            cached_sources["read_only_tunnel_sources"],
            serde_json::json!([])
        );
        assert!(
            cached_sources["tunnel_view"]["source"]
                .as_str()
                .unwrap()
                .contains("auth-key = mock-secret")
        );
        cached_draft.as_object_mut().unwrap().remove("command");
        cached_draft["expected_binding"] = cached_sources["sources"]["binding"].clone();
        let cached_plan_request = serde_json::json!({"command":"plan_cached_named_tunnel_proxy_edit",
            "cache_dir":cache, "expected_namespace_binding":cached_sources["namespace_binding"],
            "request":cached_draft});
        let cached_plan = super::request(&cached_plan_request.to_string()).unwrap();
        assert_eq!(cached_plan["plan"]["documents"], plan["documents"]);
        let cached_verify = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit",
            "envelope":cached_plan});
        let checked = super::request(&cached_verify.to_string()).unwrap();
        assert_eq!(checked["binding"], context["namespace_binding"]);
        assert!(
            cached_plan["validation"]["publication_guard_binding"]
                .as_str()
                .is_some()
        );
        let publication = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit_publication",
            "envelope":cached_plan});
        assert!(super::request(&publication.to_string()).is_err());
        let publication = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit_publication",
            "envelope":cached_plan,"published":[]});
        assert!(super::request(&publication.to_string()).is_err());
        let replacement = cleanup.0.join("rollback.conf");
        std::fs::write(&replacement, source).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        let fresh = super::request(
            &serde_json::json!({"command":"named_tunnel_proxy_sources",
            "profile_path":path,"proxy_path":path,"definition":entry.definition})
            .to_string(),
        )
        .unwrap();
        let rebound = super::request(
            &serde_json::json!({"command":"rebind_named_tunnel_proxy_sources_after_rollback",
            "profile_path":path,"proxy_path":path,"definition":entry.definition,"plan":plan,
            "restored":[{"path":path,"identity":fresh["fingerprints"][0]["identity"]}],
            "expected_binding":snapshot["binding"]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(rebound["binding"], fresh["binding"]);
        let cached_recovery = serde_json::json!({"command":"rebind_cached_named_tunnel_proxy_sources_after_rollback",
            "envelope":cached_plan,"proxy_path":path,"definition":entry.definition,
            "restored":[{"path":path,"identity":fresh["fingerprints"][0]["identity"]}],
            "expected_binding":cached_sources["sources"]["binding"]});
        let cached_rebound = super::request(&cached_recovery.to_string()).unwrap();
        let mut runtime_recovery = cached_recovery.clone();
        runtime_recovery["runtime_reloaded"] = serde_json::json!(true);
        assert_eq!(
            super::request(&runtime_recovery.to_string()).unwrap(),
            cached_rebound
        );
        assert_ne!(
            cached_rebound["namespace_binding"],
            cached_sources["namespace_binding"]
        );
        let mut invalid_recovery = cached_recovery.clone();
        invalid_recovery["restored"] = serde_json::json!([]);
        assert!(super::request(&invalid_recovery.to_string()).is_err());
        assert!(super::request(&cached_request.to_string()).is_err());
        assert!(super::request(&cached_plan_request.to_string()).is_err());
        assert!(super::request(&cached_verify.to_string()).is_err());
        assert!(super::request(&input.to_string()).is_err());
        std::fs::write(&path, format!("{source}# changed\n")).unwrap();
        assert!(super::request(&cached_recovery.to_string()).is_err());
        assert!(super::request(&verify.to_string()).is_err());
        assert!(super::request(&input.to_string()).is_err());
    }
    #[test]
    fn named_tunnel_proxy_plan_composes_drafts_without_file_access() {
        let original = "[Tailscale test]\nauth-key = mock-secret\n[Proxy]\nExample = Tailscale, section-name=test\n";
        let entry = spike_core::profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0);
        let input = serde_json::json!({
            "command": "plan_named_tunnel_proxy_edit",
            "documents": [{"path":"/mock/Example.conf","original":original,"source":original}],
            "proxy_path":"/mock/Example.conf",
            "mutation":{"kind":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":entry.definition},
            "tunnel_sources":[{"path":"/mock/Example.conf","section":"Tailscale","name":"test","changes":[{"key":"mtu","expected_value":"","value":"1300"}],"declarations":[]}]
        });
        let plan = super::request(&input.to_string()).unwrap();
        assert_eq!(plan["section"], "Tailscale");
        assert_eq!(plan["name"], "test");
        assert_eq!(plan["documents"][0]["original"], original);
        assert!(
            plan["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("mtu = 1300\n")
        );
        let mut invalid = input;
        invalid["mutation"]["expected_raw_line"] = serde_json::json!("stale");
        assert!(super::request(&invalid.to_string()).is_err());
    }
    #[test]
    fn proxy_header_editor_roundtrip_preserves_templates_and_rejects_injection() {
        let headers = super::request(r#"{"command":"parse_proxy_headers","value":"X-Token:mock:first;X-Token:mock:second;X-Padding:<random-string(4-8)>"}"#).unwrap();
        let serialized = super::request(
            &serde_json::json!({"command":"serialize_proxy_headers","headers":headers["headers"]})
                .to_string(),
        )
        .unwrap();
        assert!(
            serialized["value"]
                .as_str()
                .unwrap()
                .contains("<random-string(4-8)>")
        );
        assert_eq!(
            super::request(
                &serde_json::json!({"command":"parse_proxy_headers","value":serialized["value"]})
                    .to_string()
            )
            .unwrap(),
            headers
        );
        assert!(super::request(&serde_json::json!({"command":"serialize_proxy_headers","headers":[["X-Test","mock\r\nInjected: bad"]]}).to_string()).is_err());
        assert!(
            super::request(r#"{"command":"serialize_proxy_headers","headers":[["X-Test"]]}"#)
                .is_err()
        );
    }
    use super::*;

    #[test]
    fn profile_rename_requests_plan_without_writes_and_reject_forged_sources() {
        let directory = std::env::temp_dir().join(format!(
            "spike-rename-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Old.conf");
        std::fs::write(&path, "[Host]\nexample.test = 203.0.113.1\n").unwrap();
        let root = directory.join("Root.conf");
        std::fs::write(&root, "[Host]\n#!include Old.conf # keep\n").unwrap();
        let mut plan = request(&json!({"command":"plan_profile_rename","directory":directory,"path":path,"name":"New","protected_paths":[path]}).to_string()).unwrap();
        assert!(plan["documents"].as_array().unwrap().iter().any(|doc| {
            doc["source"]
                .as_str()
                .unwrap()
                .contains("#!include New.conf # keep")
        }));
        assert!(path.exists());
        assert!(!directory.join("New.conf").exists());
        let result = request(
            &json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[path]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(result["valid"], true);
        plan["documents"][0]["source"] = json!("[Rule]\nFINAL,REJECT\n");
        assert!(request(&json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[path]}).to_string()).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn named_ruleset_requests_preserve_scope_and_reject_policy_injection() {
        let source = "[Ruleset First]\r\nDOMAIN,one.example.test #!MACOS-ONLY\r\n[Ruleset Second]\r\nDOMAIN,other.example.test\r\n";
        let entries = request(
            &json!({"command":"ruleset_entries","source":source,"name":"First"}).to_string(),
        )
        .unwrap();
        let entry = &entries["entries"][0];
        assert_eq!(entry["requirement"], "#!MACOS-ONLY");
        let definition = json!({"rule_type":"DOMAIN","value":"new.example.test","modifiers":["extended-matching"]});
        let edited = request(&json!({"command":"edit_ruleset_entry","source":source,"name":"First","mutation":{
            "operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"definition":definition
        }}).to_string()).unwrap();
        let updated = edited["source"].as_str().unwrap();
        assert_eq!(
            updated,
            source.replace(
                "DOMAIN,one.example.test",
                "DOMAIN,new.example.test,extended-matching"
            )
        );
        request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Ruleset","arg":"First"}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated.replace("other.example.test", "changed.example.test"),"section":"Ruleset","arg":"First"}).to_string()).is_err());
        assert!(
            request(
                &json!({"command":"ruleset_entries","source":source,"name":"first"}).to_string()
            )
            .is_err()
        );
        assert!(request(&json!({"command":"serialize_ruleset","definition":{"rule_type":"DOMAIN","value":"example.test","modifiers":[],"policy":"DIRECT"}}).to_string()).is_err());
        let schema = request(r#"{"command":"ruleset_schema"}"#).unwrap();
        assert!(
            !schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "FINAL")
        );
        assert!(
            !schema["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "pre-matching")
        );
    }

    #[test]
    fn named_ruleset_file_validation_expands_sources_and_rejects_cycles_without_fetching() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ruleset-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let root = directory.join("Example.conf");
        let child = directory.join("Members.list");
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Ruleset Nested]\nDOMAIN,nested.example.test\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&child, "[Ruleset First]\nDOMAIN,example.test\nRULE-SET,Nested\nRULE-SET,https://sets.example.test/members.list\n").unwrap();
        let validate =
            json!({"command":"validate_ruleset_file","path":root,"name":"First"}).to_string();
        request(&validate).unwrap();
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Ruleset Nested]\nFINAL,DIRECT\n[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(request(&validate).is_err());
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(
            directory.join("feature.sgmodule"),
            "#!name=Feature\n[Ruleset Nested]\nDOMAIN,module.example.test\n",
        )
        .unwrap();
        request(&validate).unwrap();
        let catalog =
            spike_core::profile::profile_section_source_catalog(&root, "Ruleset", Some("First"))
                .unwrap();
        assert!(
            catalog
                .sources
                .iter()
                .any(|source| source.path == child.canonicalize().unwrap())
        );
        let installed = directory.join("installed");
        std::fs::create_dir_all(&installed).unwrap();
        std::fs::write(
            installed.join("Feature.sgmodule"),
            "#!name=Feature\n[Ruleset Nested]\nDOMAIN,module.example.test\n",
        )
        .unwrap();
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(request(&validate).is_err());
        request(&json!({"command":"validate_ruleset_file","path":root,"name":"First","installed_dir":installed}).to_string()).unwrap();
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
        for invalid in [
            "RULE-SET,First\n",
            "FINAL,DIRECT\n",
            "DOMAIN,example.test,DIRECT\n",
            "DEST-PORT,invalid\n",
            "RULE-SET,Missing\n",
        ] {
            std::fs::write(&child, format!("[Ruleset First]\n{invalid}")).unwrap();
            assert!(request(&validate).is_err(), "{invalid}");
        }
        std::fs::write(&child, "[Ruleset First]\nPROTOCOL,TCP\n").unwrap();
        std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Rule]\nRULE-SET,First,REJECT,pre-matching\nFINAL,DIRECT\n").unwrap();
        assert!(request(&validate).is_err());
        std::fs::remove_file(&child).unwrap();
        assert!(request(&validate).is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn profile_rename_confirmation_accepts_bounded_source_snapshots_above_one_megabyte() {
        let directory = std::env::temp_dir().join(format!(
            "spike-rename-large-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Old.conf");
        let source = format!("{}[Rule]\nFINAL,DIRECT\n", "# keep\n".repeat(80_000));
        std::fs::write(&path, source).unwrap();
        let plan = request(&json!({"command":"plan_profile_rename","directory":directory,"path":path,"name":"New","protected_paths":[]}).to_string()).unwrap();
        let confirmation =
            json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[]})
                .to_string();
        assert!(confirmation.len() > 1024 * 1024);
        assert_eq!(request(&confirmation).unwrap()["valid"], true);
        assert!(path.exists());
        assert!(!directory.join("New.conf").exists());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn profile_trash_requests_are_read_only_and_never_return_source_contents() {
        let directory = std::env::temp_dir().join(format!(
            "spike-trash-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        std::fs::write(&path, "[MITM]\nca-passphrase = mock-secret\n").unwrap();
        let plan = request(&json!({"command":"plan_profile_trash","directory":directory,"path":path,"protected_paths":[]}).to_string()).unwrap();
        assert!(!plan.to_string().contains("mock-secret"));
        let result = request(
            &json!({"command":"validate_profile_trash_plan","plan":plan,"protected_paths":[]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(result["valid"], true);
        assert!(path.exists());
        assert!(request(&json!({"command":"validate_profile_trash_plan","plan":plan,"protected_paths":[path]}).to_string()).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn tailscale_form_requests_bind_named_sources_and_reject_cross_section_edits() {
        let repeated = spike_core::profile::parse_str(
            "[Tailscale second]\nauth-key = mock-secret\n[Tailscale second]\nmtu = 1280\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let view = spike_core::profile::profile_section_view_source(
            &repeated,
            "Tailscale",
            Some("second"),
            None,
        )
        .unwrap();
        assert_eq!(view.matches("[Tailscale second]").count(), 2);
        let schema = request(r#"{"command":"tailscale_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 14);
        assert!(
            schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["key"] == "auth-key" && field["sensitive"] == true)
        );
        let source = "[Tailscale first]\r\nauth-key = mock-first\r\n[Tailscale second]\r\nauth-key = mock-secret\r\nmtu = 1280 // keep\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = request(
            &json!({"command":"tailscale_entries","source":source,"name":"second"}).to_string(),
        )
        .unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
        let updated = request(&json!({"command":"update_tailscale_source","source":source,"name":"second","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[]}).to_string()).unwrap();
        let text = updated["source"].as_str().unwrap();
        assert_eq!(text, source.replace("1280", "1300"));
        request(&json!({"command":"validate_section_edit","original":source,"source":text,"section":"Tailscale","arg":"second"}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","original":source,"source":text.replace("mock-first", "mock-changed"),"section":"Tailscale","arg":"second"}).to_string()).is_err());
        assert!(request(&json!({"command":"validate_section_edit","original":source,"source":text,"section":"Tailscale"}).to_string()).is_err());
        assert!(
            request(
                &json!({"command":"tailscale_entries","source":source,"name":"second]\n[Rule"})
                    .to_string()
            )
            .is_err()
        );
    }

    #[test]
    fn subnet_settings_form_and_source_requests_preserve_parse_only_behavior() {
        let schema = request(r#"{"command":"ssid_setting_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 7);
        assert!(
            schema["notice"]
                .as_str()
                .unwrap()
                .contains("does not apply")
        );
        let body = "SSID:Mock suspend=true,dns-server=192.0.2.53,system,future=retained";
        let definition =
            request(&json!({"command":"parse_ssid_setting", "body":body}).to_string()).unwrap();
        let values = request(
            &json!({"command":"ssid_setting_form_values", "definition":definition}).to_string(),
        )
        .unwrap();
        assert_eq!(values["values"].as_array().unwrap().len(), 7);
        let changed = request(
            &json!({"command":"update_ssid_setting_form", "definition":definition,
            "changes":[{"key":"suspend","index":0,"expected_value":"true","value":"false"}]})
            .to_string(),
        )
        .unwrap();
        let serialized =
            request(&json!({"command":"serialize_ssid_setting", "definition":changed}).to_string())
                .unwrap();
        let source = "[SSID Setting]\r\nSSID:Mock suspend=true #!MACOS-ONLY # keep\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let edited = request(&json!({"command":"edit_ssid_setting_entry", "source":source,
            "mutation":{"operation":"update","line":2,"expected_raw_line":"SSID:Mock suspend=true #!MACOS-ONLY # keep\r\n","body":serialized["body"]}}).to_string()).unwrap();
        request(&json!({"command":"validate_section_edit", "section":"SSID Setting", "original":source,"source":edited["source"]}).to_string()).unwrap();
        assert!(
            edited["source"]
                .as_str()
                .unwrap()
                .contains("#!MACOS-ONLY # keep\r\n")
        );
        assert!(request(&json!({"command":"validate_section_edit", "section":"SSID Setting", "original":source,
            "source":source.replace("suspend=true", "suspend=invalid")}).to_string()).is_err());
        let entries =
            request(&json!({"command":"ssid_setting_entries", "source":source}).to_string())
                .unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn ponte_form_requests_preserve_source_only_status() {
        let schema = request(r#"{"command":"ponte_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 2);
        assert!(
            schema["notice"]
                .as_str()
                .unwrap()
                .contains("does not run Ponte")
        );
        let source = "[Ponte]\nclient-proxy-name = Old # keep\nfuture = retained\n";
        let updated = request(&json!({"command":"update_ponte_source", "source":source,
            "changes":[{"key":"client-proxy-name","expected_value":"Old","value":"New"}], "declarations":[]}).to_string()).unwrap();
        assert_eq!(updated["source"], source.replace("= Old", "= New"));
        request(
            &json!({"command":"validate_section_edit", "section":"Ponte", "original":source,
            "source":updated["source"]})
            .to_string(),
        )
        .unwrap();
        assert!(
            request(
                &json!({"command":"validate_section_edit", "section":"Ponte", "original":source,
            "source":format!("{}[Rule]\nFINAL,REJECT\n", updated["source"].as_str().unwrap())})
                .to_string()
            )
            .is_err()
        );
        let entries =
            request(&json!({"command":"ponte_entries","source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn snell_server_form_requests_preserve_source_only_status_and_boundaries() {
        let schema = request(r#"{"command":"snell_server_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
        assert!(schema["notice"].as_str().unwrap().contains("does not run"));
        assert!(
            schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["key"] == "psk" && field["sensitive"] == true)
        );
        let source = "[Snell Server]\nversion = 6\nport = 6160 // retained\npsk = mock-secret\nfuture-field = retained\n[Rule]\nFINAL,DIRECT\n";
        let entries =
            request(&json!({"command":"snell_server_entries","source":source}).to_string())
                .unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 4);
        let updated = request(&json!({"command":"update_snell_server_source","source":source,"changes":[{"key":"port","expected_value":"6160","value":"6161"}],"declarations":[]}).to_string()).unwrap();
        assert_eq!(updated["source"], source.replace("6160", "6161"));
        request(&json!({"command":"validate_section_edit","section":"Snell Server","original":source,"source":updated["source"]}).to_string()).unwrap();
        for candidate in [
            source.replace("6160", "0"),
            source.replace("FINAL,DIRECT", "FINAL,REJECT"),
        ] {
            assert!(request(&json!({"command":"validate_section_edit","section":"Snell Server","original":source,"source":candidate}).to_string()).is_err());
        }
    }

    #[test]
    fn dhcp_form_requests_keep_source_only_status_and_scoped_edits() {
        let schema = request(r#"{"command":"dhcp_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
        assert!(schema["notice"].as_str().unwrap().contains("does not run"));
        assert!(
            schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .all(|field| field.get("default_value").is_none())
        );
        let source = "[DHCP]\nmax-lease-time = 86400 // retained\nfuture-field = retained\n[Rule]\nFINAL,DIRECT\n";
        let entries =
            request(&json!({"command":"dhcp_entries","source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"][0]["key"], "max-lease-time");
        let updated = request(&json!({"command":"update_dhcp_source","source":source,"changes":[{"key":"max-lease-time","expected_value":"86400","value":"7200"}],"declarations":[]}).to_string()).unwrap();
        assert_eq!(updated["source"], source.replace("86400", "7200"));
        request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":updated["source"]}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":source.replace("86400", "0")}).to_string()).is_err());
        assert!(request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":source.replace("FINAL,DIRECT", "FINAL,REJECT")}).to_string()).is_err());
    }

    #[test]
    fn testing_form_requests_share_defaults_bounds_and_source_guards() {
        let repeated = parse_str(
            "[Testing]\ndownload-concurrency = 4\n[Testing]\nupload-concurrency = 3\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let view =
            spike_core::profile::profile_section_view_source(&repeated, "Testing", None, None)
                .unwrap();
        assert_eq!(view.matches("[Testing]").count(), 2);
        let schema = request(r#"{"command":"testing_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 9);
        assert!(
            schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(
                    |field| field["key"] == "download-concurrency" && field["default_value"] == "4"
                )
        );
        let source = "[Testing]\r\ndownload-concurrency = 4 // keep\r\nupload-duration-limit = 10s #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT";
        let entries =
            request(&json!({"command":"testing_entries","source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
        assert_eq!(entries["entries"][1]["requirement"], "#!MACOS-ONLY");
        let updated = request(&json!({"command":"update_testing_source","source":source,"changes":[{"key":"download-concurrency","expected_value":"4","value":"3"}],"declarations":[]}).to_string()).unwrap();
        let updated = updated["source"].as_str().unwrap();
        assert_eq!(updated, source.replace("= 4", "= 3"));
        request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Testing"}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated.replace("FINAL,DIRECT", "FINAL,REJECT"),"section":"Testing"}).to_string()).is_err());
        assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Testing","arg":"unexpected"}).to_string()).is_err());
        let error = request(&json!({"command":"update_testing_source","source":source,"changes":[{"key":"upload-url","expected_value":"","value":"https://mock-user:invalid-mock-secret@upload.example.test/"}],"declarations":[]}).to_string()).unwrap_err().to_string();
        assert!(!error.contains("invalid-mock-secret"));
    }

    #[test]
    fn mtproto_form_requests_keep_physical_sources_and_validate_values() {
        let schema = request(r#"{"command":"mtproto_schema"}"#).unwrap();
        assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
        assert!(
            schema["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["key"] == "secret" && field["sensitive"] == true)
        );
        let source = format!(
            "[MTProto]\ninterface = 127.0.0.1\nport = 1083 // listener\nsecret = {}\n",
            "01".repeat(16)
        );
        let entries =
            request(&json!({"command":"mtproto_entries","source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 3);
        let update = json!({"command":"update_mtproto_source","source":source,"changes":[{"key":"port","expected_value":"1083","value":"2083"}],"declarations":[]});
        let updated = request(&update.to_string()).unwrap()["source"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(updated, source.replace("1083", "2083"));
        request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"MTProto"}).to_string()).unwrap();
        assert!(request(&json!({"command":"update_mtproto_source","source":"[MTProto]\nport = 1083\n","changes":[],"declarations":[]}).to_string()).is_err());
        request(&json!({"command":"update_mtproto_source","source":"[MTProto]\nport = 1083\n","changes":[],"declarations":[],"fragment":true}).to_string()).unwrap();
        let error = request(&json!({"command":"update_mtproto_source","source":source,"changes":[{"key":"secret","expected_value":"01".repeat(16),"value":"invalid-mock-secret"}],"declarations":[]}).to_string()).unwrap_err().to_string();
        assert!(!error.contains("invalid-mock-secret"));
    }

    #[test]
    fn section_source_catalog_returns_physical_bindings_and_guarded_documents() {
        let directory = std::env::temp_dir().join(format!(
            "spike-source-catalog-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        let selected = directory.join("Scripts.dconf");
        std::fs::write(&path, "[Script]\n#!include Scripts.dconf\n").unwrap();
        std::fs::write(&selected, "[Script]\nExample = true\n").unwrap();
        let result = request(
            &json!({"command":"file_section_sources","path":path,"section":"Script"}).to_string(),
        )
        .unwrap();
        assert_eq!(result["sources"].as_array().unwrap().len(), 2);
        assert_eq!(
            result["sources"][1]["path"],
            selected.canonicalize().unwrap().to_str().unwrap()
        );
        assert_eq!(result["sources"][1]["read_only"], false);
        assert_eq!(result["sources"][1]["local_declarations"], 1);
        assert_eq!(result["has_remote_sources"], false);
        assert_eq!(result["documents"].as_array().unwrap().len(), 2);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn external_ruleset_requests_use_plain_members_and_guard_bound_plans() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ruleset-resource-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        let resource = directory.join("Rules.list");
        let raw = "RULE-SET:Rules.list = server:system\n";
        std::fs::write(&path, format!("[Host]\n{raw}[Rule]\nFINAL,DIRECT\n")).unwrap();
        let original = "# retained\r\nDOMAIN,example.test,extended-matching\r\n";
        std::fs::write(&resource, original).unwrap();
        let declaration = json!({"path":path,"source_path":path,"section":"Host","line":2,"expected_raw_line":raw});
        let mut read = declaration.clone();
        read["command"] = json!("read_rule_resource");
        let document = request(&read.to_string()).unwrap();
        assert_eq!(document["resource_type"], "RULE-SET");
        let entries =
            request(&json!({"command":"ruleset_resource_entries","source":original}).to_string())
                .unwrap();
        assert_eq!(
            entries["entries"][0]["definition"]["modifiers"],
            json!(["extended-matching"])
        );
        let candidate = request(&json!({"command":"edit_ruleset_resource_entry","source":original,"mutation":{"operation":"update","line":2,"expected_raw_line":document["entries"][0]["raw_line"],"definition":{"rule_type":"DOMAIN","value":"new.example.test","modifiers":["extended-matching"]}}}).to_string()).unwrap();
        let plan = request(&json!({"command":"plan_rule_resource_edit","declaration":declaration,"expected_resource_path":document["path"],"expected_binding":document["binding"],"content":candidate["source"]}).to_string()).unwrap();
        assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
        assert_eq!(std::fs::read_to_string(&resource).unwrap(), original);
        assert!(request(&json!({"command":"edit_ruleset_resource_entry","source":original,"mutation":{"operation":"add","definition":{"rule_type":"DOMAIN","value":"example.test","modifiers":[],"policy":"DIRECT"}}}).to_string()).is_err());
        let disabled = request(&json!({"command":"set_ruleset_resource_entry_enabled","source":original,"line":2,"expected_raw_line":document["entries"][0]["raw_line"],"enabled":false}).to_string()).unwrap();
        assert_eq!(
            disabled["source"],
            original.replace("\nDOMAIN", "\n#DOMAIN")
        );
        let listed = request(
            &json!({"command":"ruleset_resource_disabled_entries","source":disabled["source"]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            listed["entries"][0]["value"],
            "DOMAIN,example.test,extended-matching"
        );
        let restored = request(&json!({"command":"set_ruleset_resource_entry_enabled","source":disabled["source"],"line":2,"expected_raw_line":listed["entries"][0]["raw_line"],"enabled":true}).to_string()).unwrap();
        assert_eq!(restored["source"], original);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn local_cached_resource_command_preserves_ancestors_and_rejects_stale_bindings() {
        let directory = std::env::temp_dir().join(format!(
            "spike-local-cache-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cache = directory.join("cache");
        std::fs::create_dir_all(cache.join("ruleset")).unwrap();
        let path = directory.join("Example.conf");
        let local = directory.join("Outer.list");
        let url = "http://127.0.0.1:9/domains";
        let raw = "RULE-SET,Outer.list,DIRECT\n";
        let source = format!("[Rule]\n{raw}FINAL,DIRECT\n");
        std::fs::write(&path, &source).unwrap();
        std::fs::write(&local, format!("DOMAIN-SET,{url}\n")).unwrap();
        // SHA-256 cache identity of the loopback URL above.
        let cached = cache
            .join("ruleset/0fe57ff121ab547238bfa99c7cce8eeba6dc8e8a0c448f5f155dfd5766b99273.txt");
        std::fs::write(&cached, ".example.test\r\n").unwrap();
        let document = request(&json!({"command":"read_rule_resource","path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw}).to_string()).unwrap();
        let resource = json!({"navigation":{"declaration":{"path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw},
            "selections":[{"expected_path":document["path"],"expected_binding":document["binding"],"line":1,"expected_raw_line":format!("DOMAIN-SET,{url}\n")}]}});
        let mut input =
            json!({"command":"cached_local_rule_resource","cache_dir":cache,"resource":resource});
        let result = request(&input.to_string()).unwrap();
        assert_eq!(result["document"]["read_only"], true);
        assert_eq!(result["document"]["content"], ".example.test\r\n");
        input["expected_binding"] = result["binding"].clone();
        std::fs::write(&cached, ".changed.example.test\n").unwrap();
        assert!(request(&input.to_string()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert_eq!(
            std::fs::read_to_string(&local).unwrap(),
            format!("DOMAIN-SET,{url}\n")
        );
        assert!(!cache.join("remote-cache.lock").exists());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn named_resource_source_commands_bind_physical_choices_without_writes() {
        let directory = std::env::temp_dir().join(format!(
            "spike-named-source-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        let raw = "RULE-SET,Named,DIRECT\n";
        let source = format!("[Rule]\n{raw}FINAL,DIRECT\n[Ruleset Named]\nDOMAIN,example.test\n");
        std::fs::write(&path, &source).unwrap();
        let declaration = json!({"path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw});
        let document = request(&json!({"command":"read_rule_resource","path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw}).to_string()).unwrap();
        let resource = json!({"declaration":declaration,"expected_resource_path":document["path"],"expected_binding":document["binding"],"source_path":path});
        let selected = request(&json!({"command":"read_rule_resource_sources","declaration":declaration,
            "expected_resource_path":document["path"],"expected_binding":document["binding"],"source_path":path}).to_string()).unwrap();
        assert_eq!(selected["sources"].as_array().unwrap().len(), 1);
        assert_eq!(selected["document"]["read_only"], false);
        let plan = request(&json!({"command":"plan_rule_resource_source_edit","resource":resource,
            "expected_source_binding":selected["document"]["binding"],"content":source.replace("DOMAIN,example.test","DOMAIN,new.example.test")}).to_string()).unwrap();
        assert_eq!(plan["documents"].as_array().unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn domain_set_commands_bind_local_resources_and_keep_plans_private() {
        let directory = std::env::temp_dir().join(format!(
            "spike-domain-set-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        let resource = directory.join("Domains.list");
        for (section, raw) in [
            ("Rule", "DOMAIN-SET,Domains.list,DIRECT\n"),
            ("Host", "domain-set:Domains.list = server:system\n"),
        ] {
            std::fs::write(&path, format!("[{section}]\n{raw}[Rule]\nFINAL,DIRECT\n")).unwrap();
            std::fs::write(&resource, "# comment\n.example.test\n").unwrap();
            let document = request(&json!({"command":"read_domain_set_resource","path":path,"source_path":path,"section":section,"line":2,"expected_raw_line":raw}).to_string()).unwrap();
            assert_eq!(document["entries"][0]["rule_type"], "DOMAIN-SUFFIX");
            let candidate = request(&json!({"command":"edit_domain_set_entry","source":document["content"],"mutation":{"operation":"update","line":2,"expected_raw_line":".example.test\n","value":".new.example.test"}}).to_string()).unwrap();
            let plan = request(&json!({"command":"plan_domain_set_resource_edit","declaration":{"path":path,"source_path":path,"section":section,"line":2,"expected_raw_line":raw},"expected_resource_path":document["path"],"expected_binding":document["binding"],"content":candidate["source"]}).to_string()).unwrap();
            assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
            assert_eq!(
                std::fs::read_to_string(&resource).unwrap(),
                "# comment\n.example.test\n"
            );
            assert!(request(&json!({"command":"edit_domain_set_entry","source":"example.test\n","mutation":{"operation":"add","value":"other.example.test","policy":"DIRECT"}}).to_string()).is_err());
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn script_source_commands_bind_files_and_never_publish_the_plan() {
        let directory = std::env::temp_dir().join(format!(
            "spike-script-source-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("Example.conf");
        let script = directory.join("example.js");
        let raw = "Example = type=generic,script-path=example.js\n";
        std::fs::write(&path, format!("[Script]\n{raw}")).unwrap();
        std::fs::write(&script, "$done({});").unwrap();
        let document = request(&json!({"command":"read_script_source","path":path,"source_path":path,"line":2,"expected_raw_line":raw}).to_string()).unwrap();
        assert_eq!(document["content"], "$done({});");
        assert_eq!(document["read_only"], false);
        assert_eq!(document["kind"], "local");
        let plan = request(&json!({"command":"plan_script_source_edit","path":path,"source_path":path,"line":2,"expected_raw_line":raw,"expected_script_path":document["path"],"expected_sha256":document["sha256"],"content":"while (true) {}"}).to_string()).unwrap();
        assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
        assert_eq!(std::fs::read_to_string(script).unwrap(), "$done({});");
        assert!(
            request(
                &json!({"command":"validate_script_source_syntax","content":"const x = ;"})
                    .to_string()
            )
            .is_err()
        );
        let inline_raw = "Example = true #!MACOS-ONLY # keep\n";
        std::fs::write(&path, format!("[Script]\n{inline_raw}")).unwrap();
        let inline = request(&json!({"command":"read_script_source","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw}).to_string()).unwrap();
        assert_eq!(inline["kind"], "inline");
        assert_eq!(inline["content"], "true");
        let destination = directory.join("local.js");
        let copy = request(&json!({"command":"plan_script_source_copy","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw,"expected_script_path":inline["path"],"expected_sha256":inline["sha256"],"original_content":"true","content":"false","destination":destination}).to_string()).unwrap();
        assert_eq!(copy["creations"][0]["source"], "false");
        assert!(
            copy["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("type=rule,script-path=")
        );
        assert!(!destination.exists());
        let inline_plan = request(&json!({"command":"plan_script_source_edit","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw,"expected_script_path":inline["path"],"expected_sha256":inline["sha256"],"content":"false"}).to_string()).unwrap();
        assert_eq!(inline_plan["documents"].as_array().unwrap().len(), 1);
        assert_eq!(
            inline_plan["documents"][0]["source"],
            "[Script]\nExample = false #!MACOS-ONLY # keep\n"
        );
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            format!("[Script]\n{inline_raw}")
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn module_metadata_inspection_is_offline_and_preserves_requirements() {
        let value = request(&json!({"command":"module_source_info","source":"#!name=Example\n#!arguments=host=example.test\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n[Script]\n#!include missing.dconf\n"}).to_string()).unwrap();
        assert_eq!(value["name"], "Example");
        assert_eq!(value["arguments"]["host"], "example.test");
        assert_eq!(value["requirement"], "CORE_VERSION>=99999");
    }

    #[test]
    fn script_edits_preserve_noop_legacy_bytes_and_validate_fields() {
        let source = "[Script]\r\nExample  = http-request ^https://example.test/, script-path=missing.js, timeout=1, timeout=2, requires-body=YES #!MACOS-ONLY\r\n[Scripting]\r\nOther = const:true\r\n";
        let list = request(
            &json!({"command":"script_entries","source":source,"section":"Script"}).to_string(),
        )
        .unwrap();
        let entry = &list["entries"][0];
        assert_eq!(list["entries"].as_array().unwrap().len(), 1);
        assert_eq!(entry["inspection"]["kind"], "http-request");
        let definition = entry["inspection"]["definition"].clone();
        let edit = |definition: Value| {
            request(&json!({"command":"update_script_entry","source":source,"line":entry["line"],"expected_raw_line":entry["raw_line"],"name":"Example","definition":definition}).to_string())
        };
        assert_eq!(edit(definition.clone()).unwrap()["source"], source);
        let mut changed = definition.clone();
        changed["parameters"][4][1] = json!("3");
        let updated = edit(changed).unwrap();
        assert!(
            updated["source"]
                .as_str()
                .unwrap()
                .contains("timeout=1,timeout=3,requires-body=YES #!MACOS-ONLY\r\n")
        );
        assert!(request(&json!({"command":"delete_script_entry","source":updated["source"],"line":entry["line"],"expected_raw_line":entry["raw_line"]}).to_string()).is_err());
        for body in [
            "type=cron,script-path=missing.js",
            "type=cron,cronexp=invalid,script-path=missing.js",
            "type=http-request,pattern=[,script-path=missing.js",
            "type=dns,requires-body=invalid,script-path=missing.js",
        ] {
            assert!(request(&json!({"command":"serialize_script","definition":{"parameters":[],"raw_body":body}}).to_string()).is_err());
        }
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}");
        let entry = request(&json!({"command":"script_entries","source":managed}).to_string())
            .unwrap()["entries"][0]
            .clone();
        assert!(request(&json!({"command":"update_script_entry","source":managed,"line":entry["line"],"expected_raw_line":entry["raw_line"],"name":"Example","definition":definition}).to_string()).is_err());
        let schema = request(r#"{"command":"script_schema"}"#).unwrap();
        assert_eq!(schema["types"].as_array().unwrap().len(), 7);
        assert_eq!(
            schema["fields"][3]["choices"],
            json!([
                "network-changed",
                "notification",
                "engine-started",
                "profile-reloaded"
            ])
        );
        assert_eq!(
            schema["fields"][4]["default_value"],
            spike_core::runtime::SCRIPT_DEFAULT_TIMEOUT_SECS.to_string()
        );
    }

    #[test]
    fn host_requests_share_runtime_semantics_and_guard_raw_lines() {
        for (name, value, kind) in [
            ("*.example.test", "192.0.2.1, 2001:db8::1", "addresses"),
            ("alias.example.test", "target.example.test", "alias"),
            (
                "alias.example.test",
                "target.example.test, server:192.0.2.53",
                "alias",
            ),
            (
                "pinned.example.test",
                "192.0.2.1, server:192.0.2.53",
                "addresses",
            ),
            (
                "example.test",
                "server:system, 192.0.2.53:5353",
                "resolvers",
            ),
            (
                "example.test",
                "server:https://dns.example.test/dns-query",
                "resolvers",
            ),
            ("example.test", "script:Resolver", "script"),
            ("DOMAIN-SET:domains.list", "server:syslib", "resolvers"),
            ("RULE-SET:rules.list", "192.0.2.1", "addresses"),
        ] {
            let definition = json!({"name": name, "value": value});
            let encoded =
                request(&json!({"command":"serialize_host", "definition":definition}).to_string())
                    .unwrap();
            let source = format!("[Host]\n{}\n", encoded["body"].as_str().unwrap());
            let entries =
                request(&json!({"command":"host_entries", "source":source}).to_string()).unwrap();
            assert_eq!(entries["entries"][0]["kind"], kind);
            assert_eq!(entries["entries"][0]["definition"], definition);
            assert_eq!(
                entries["entries"][0]["resource_type"],
                spike_core::profile::host_set_reference(name)
                    .map_or(Value::Null, |(kind, _)| json!(kind))
            );
        }
        for value in [
            "server:",
            "server:invalid endpoint",
            "script:",
            "192.0.2.1, invalid",
            "bad alias",
            "192.0.2.1, 192.0.2.2, server:192.0.2.53",
            "target.example.test, server:",
        ] {
            assert!(request(&json!({"command":"serialize_host", "definition":{"name":"example.test", "value":value}}).to_string()).is_err());
        }
        assert!(request(&json!({"command":"serialize_host", "definition":{"name":"domain-set:domains.list", "value":"script:MockResolver"}}).to_string()).is_err());
        for value in [
            "alias.example.test",
            "alias.example.test, server:192.0.2.53",
        ] {
            assert!(request(&json!({"command":"serialize_host", "definition":{"name":"domain-set:domains.list", "value":value}}).to_string()).is_ok());
        }
        let source = "[Host]\nA1.Alias.Example.Test.=b1.target.example.test\n0f0f0f0f-1111-2222-3333-444444444444.alias.example.test=b1.target.example.test,server:192.0.2.53\n";
        let entries = request(&json!({"command":"host_entries", "source":source}).to_string())
            .unwrap()["entries"]
            .clone();
        assert_eq!(
            entries[0]["definition"],
            json!({"name":"A1.Alias.Example.Test.", "value":"b1.target.example.test"})
        );
        assert_eq!(
            entries[1]["definition"]["value"],
            "b1.target.example.test,server:192.0.2.53"
        );
        for entry in entries.as_array().unwrap() {
            assert_eq!(entry["kind"], "alias");
            assert_eq!(entry["error"], Value::Null);
        }
        let source = "[Host]\nexample.test = 192.0.2.1 #!MACOS-ONLY\n";
        let entry = request(&json!({"command":"host_entries", "source":source}).to_string())
            .unwrap()["entries"][0]
            .clone();
        let updated = request(&json!({"command":"update_host_entry", "source":source, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":{"name":"example.test", "value":"server:force-syslib"}}).to_string()).unwrap();
        assert!(
            updated["source"]
                .as_str()
                .unwrap()
                .contains("server:force-syslib #!MACOS-ONLY")
        );
        assert!(request(&json!({"command":"delete_host_entry", "source":updated["source"], "line":entry["line"], "expected_raw_line":entry["raw_line"]}).to_string()).is_err());
    }

    #[test]
    fn expanded_host_errors_and_script_catalog_use_local_include_definitions() {
        let directory = std::env::temp_dir().join(format!(
            "spike-host-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let root = directory.join("Example.conf");
        std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Host]\n#!include Hosts.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(directory.join("Scripts.dconf"), "[Script]\nResolver = type=dns,script-path=script.js\nOther = type=generic,script-path=other.js\n").unwrap();
        std::fs::write(
            directory.join("Hosts.dconf"),
            "[Host]\nexample.test = script:Resolver\n",
        )
        .unwrap();
        let errors = || {
            request(&json!({"command":"file_errors", "path":root}).to_string()).unwrap()["errors"]
                .clone()
        };
        assert_eq!(errors(), json!([]));
        std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Scripting]\nCheck = type=rule,script-path=missing.js\n[Host]\n#!include Hosts.dconf\n[Rule]\nAND,((SCRIPT,check),(DOMAIN,example.test)),DIRECT\nFINAL,DIRECT\n").unwrap();
        assert_eq!(errors(), json!([]));
        std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Scripting]\nCheck = type=dns,script-path=missing.js\n[Host]\n#!include Hosts.dconf\n[Rule]\nAND,((SCRIPT,check),(DOMAIN,example.test)),DIRECT\nFINAL,DIRECT\n").unwrap();
        assert!(
            errors()
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().unwrap().contains("undefined rule script"))
        );
        std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Host]\n#!include Hosts.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let names =
            request(&json!({"command":"file_dns_script_names", "path":root}).to_string()).unwrap();
        assert_eq!(names["names"], json!(["Resolver"]));
        std::fs::write(
            directory.join("Hosts.dconf"),
            "[Host]\nexample.test = script:Other\n",
        )
        .unwrap();
        assert!(
            errors()
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().unwrap().contains("undefined DNS script"))
        );
        std::fs::write(
            directory.join("Hosts.dconf"),
            "[Host]\nexample.test = server:invalid endpoint\n",
        )
        .unwrap();
        assert!(
            errors()
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error.as_str().unwrap().contains("invalid Host mapping"))
        );
        let projection = request(
            &json!({"command":"file_section_source", "path":root, "section":"Host"}).to_string(),
        )
        .unwrap();
        assert!(
            projection["source"]
                .as_str()
                .unwrap()
                .contains("example.test = server:invalid endpoint")
        );
    }

    #[test]
    fn rule_requests_preserve_conditions_and_scope_validation() {
        let original = "[Proxy]\n#!include Nodes.dconf\n[Rule]\nDOMAIN,example.test,DIRECT //!REQUIREMENT VERSION >= 5\nFINAL,DIRECT\n[Host]\nlocal.example.test = 192.0.2.1\n";
        let entries =
            request(&json!({"command":"rule_entries", "source":original}).to_string()).unwrap();
        let entry = &entries["entries"][0];
        let definition = json!({"rule_type":"DOMAIN", "value":"example.test", "policy":"Included", "modifiers":["no-resolve"]});
        let updated = request(&json!({"command":"update_rule_entry", "source":original, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":definition}).to_string()).unwrap();
        let source = updated["source"].as_str().unwrap();
        assert!(source.contains("Included,no-resolve //!REQUIREMENT VERSION >= 5"));
        let validate = |source: &str| {
            request(&json!({"command":"validate_section_edit", "section":"Rule", "original":original, "source":source}).to_string())
        };
        assert!(validate(source).is_ok());
        assert!(validate(&source.replace("192.0.2.1", "192.0.2.2")).is_err());
        assert!(validate(&source.replace("DOMAIN,example.test", "DEST-PORT,invalid")).is_err());
        assert!(request(&json!({"command":"update_rule_entry", "source":source, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":definition}).to_string()).is_err());
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{original}");
        assert!(request(&json!({"command":"validate_section_edit", "section":"Rule", "original":managed, "source":source}).to_string()).is_err());
        assert!(
            request(&json!({"command":"rule_schema"}).to_string()).unwrap()["types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["name"] == "FINAL")
        );
        let disabled = request(&json!({"command":"set_rule_entry_enabled", "source":original, "line":5, "expected_raw_line":"FINAL,DIRECT\n", "enabled":false}).to_string()).unwrap();
        let disabled = disabled["source"].as_str().unwrap();
        assert_eq!(disabled, original.replace("\nFINAL", "\n#FINAL"));
        let notes =
            request(&json!({"command":"rule_notes", "source":disabled}).to_string()).unwrap();
        assert_eq!(notes["notes"][0]["disabled"]["rule_type"], "FINAL");
        assert!(request(&json!({"command":"set_rule_entry_enabled", "source":original, "line":entry["line"], "expected_raw_line":entry["raw_line"], "enabled":false}).to_string()).is_err());
    }

    #[test]
    fn file_section_view_preserves_include_order_and_requirements() {
        let directory = std::env::temp_dir().join(format!(
            "spike-section-view-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        std::fs::write(
            &path,
            "[Proxy]\nLocal = direct\n#!include A.dconf, B.dconf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(directory.join("A.dconf"), "[Proxy]\nFirst = direct //!REQUIREMENT VERSION >= 5\n[Host]\nlocal.example.test = 192.0.2.1\n").unwrap();
        std::fs::write(
            directory.join("B.dconf"),
            "[Proxy]\n#!include C.dconf\nLast = reject\n",
        )
        .unwrap();
        std::fs::write(directory.join("C.dconf"), "[Proxy]\nNested = direct\n").unwrap();
        let query = || {
            request(
                &json!({"command": "file_section_source", "path": path, "section": "Proxy"})
                    .to_string(),
            )
        };
        let result = query().unwrap();
        let source = result["source"].as_str().unwrap();
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["Local", "First", "Nested", "Last"]
        );
        assert_eq!(
            entries[1].requirement.as_deref(),
            Some("#!REQUIREMENT VERSION >= 5")
        );
        assert!(!source.contains("[Host]"));
        std::fs::write(directory.join("C.dconf"), "[General]\nipv6 = false\n").unwrap();
        assert!(query().is_err());
        std::fs::write(
            directory.join("C.dconf"),
            "[Proxy]\n#!include https://config.example.test/profile\n",
        )
        .unwrap();
        assert!(query().is_err());
        assert!(request(&json!({"command": "file_section_source", "path": path, "section": "Proxy]\n[Host"}).to_string()).is_err());
    }

    #[test]
    fn section_validation_preserves_unused_sections_and_file_metadata() {
        let original =
            "# keep\r\n[Proxy]\r\nExample = direct\r\n[Host]\r\nlocal.example.test = 192.0.2.1\r\n";
        let request_edit = |source: String| {
            request(&json!({ "command": "validate_section_edit", "original": original, "source": source, "section": "Proxy" }).to_string())
        };
        assert!(request_edit(original.replace("Example = direct", "Example = reject")).is_ok());
        assert!(request_edit(original.replace("192.0.2.1", "192.0.2.2")).is_err());
        assert!(request_edit(original.replace("# keep", "# changed")).is_err());
    }

    #[test]
    fn websocket_header_requests_preserve_order_and_distinguish_http_grammar() {
        let rows = json!([
            ["Host", "cover.example.test"],
            ["X-Test", "one"],
            ["X-Test", "two"],
            ["Cookie", "a=1;b=2"]
        ]);
        let encoded =
            request(&json!({"command":"serialize_websocket_headers", "headers":rows}).to_string())
                .unwrap();
        assert_eq!(
            encoded["value"],
            "Host: cover.example.test|X-Test: one|X-Test: two|Cookie: a=1;b=2"
        );
        let decoded = request(
            &json!({"command":"parse_websocket_headers", "value":encoded["value"]}).to_string(),
        )
        .unwrap();
        assert_eq!(decoded["headers"], rows);
        assert!(request(&json!({"command":"serialize_websocket_headers", "headers":[["X-Test", "mock|bad"]]}).to_string()).is_err());
        assert!(request(&json!({"command":"parse_websocket_headers", "value":"X-Test:mock-secret\r\nInjected:bad"}).to_string()).unwrap_err().to_string().contains("Invalid WebSocket"));
    }

    #[test]
    fn client_certificate_names_expand_sources_without_returning_key_material() {
        let directory = std::env::temp_dir().join(format!(
            "spike-cert-names-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let keys = directory.join("Keys.dconf");
        std::fs::write(&path, "[Keystore]\nRoot = type=p12,base64=bW9jaw==\n#!include Keys.dconf\nChanged = type=p12,base64=bW9jaw==\nChanged = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&keys, "[Keystore]\nDetached = base64=bW9jaw==,password=mock-secret\nSSH = type=openssh-private-key,base64=bW9jaw==\nInvalid = type=unknown,base64=bW9jaw==\n").unwrap();
        let input = json!({"command":"file_client_certificate_names", "path":path}).to_string();
        let result = request(&input).unwrap();
        assert_eq!(result, json!({"names":["Detached", "Root"]}));
        assert!(!result.to_string().contains("bW9jaw"));
        assert!(!result.to_string().contains("mock-secret"));
        let ssh_input = json!({"command":"file_ssh_private_key_names", "path":path}).to_string();
        let ssh_result = request(&ssh_input).unwrap();
        assert_eq!(ssh_result, json!({"names":["Changed", "SSH"]}));
        assert!(!ssh_result.to_string().contains("bW9jaw"));
        assert!(!ssh_result.to_string().contains("mock-secret"));
        std::fs::write(&keys, "[Keystore]\nroot = type=p12,base64=bW9jaw==\n").unwrap();
        assert!(request(&input).is_err());
        assert!(request(&ssh_input).is_err());
        std::fs::write(&keys, "[Keystore]\n#!include https://example.test/keys\n").unwrap();
        assert!(request(&input).is_err());
        assert!(request(&ssh_input).is_err());
        std::fs::write(&keys, "[Keystore]\n#!include Missing.dconf\n").unwrap();
        assert!(request(&input).is_err());
        assert!(request(&ssh_input).is_err());
    }

    #[test]
    fn file_errors_validate_references_in_local_detached_sections() {
        let directory = std::env::temp_dir().join(format!(
            "spike-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let nodes = directory.join("Nodes.dconf");
        std::fs::write(
            &path,
            "[Proxy]\nRootOnly = direct\n#!include Nodes.dconf\n[Proxy Group]\nGroup = select,Example,RootOnly\n[Rule]\nFINAL,Group\n",
        )
        .unwrap();
        std::fs::write(&nodes, "[Proxy]\nExample = direct\n").unwrap();
        let input = json!({ "command": "file_errors", "path": path }).to_string();
        assert_eq!(request(&input).unwrap()["errors"], json!([]));
        let catalog =
            request(&json!({ "command": "file_policy_names", "path": path }).to_string()).unwrap();
        let policies = catalog["policies"].as_array().unwrap();
        for name in ["RootOnly", "Example", "Group", "DIRECT", "REJECT"] {
            assert!(policies.contains(&json!(name)));
        }
        let choices = catalog["policy_choices"].as_array().unwrap();
        assert_eq!(
            choices
                .iter()
                .filter(|choice| choice["kind"] == "proxy")
                .map(|choice| choice["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["RootOnly", "Example"]
        );
        for (name, kind) in [
            ("Example", "proxy"),
            ("Group", "group"),
            ("DIRECT", "builtin"),
        ] {
            assert!(choices.contains(&json!({"name": name, "kind": kind})));
        }
        let rename = request(
            &json!({ "command": "plan_file_policy_rename", "path": path, "source_path": nodes,
            "line": 2, "expected_raw_line": "Example = direct\n", "name": "Renamed" })
            .to_string(),
        )
        .unwrap();
        assert_eq!(rename["documents"].as_array().unwrap().len(), 2);
        assert_eq!(rename["declarations_changed"], 1);
        assert_eq!(rename["references_changed"], 1);
        assert_eq!(rename["external_references"], false);
        let deletion_profile = directory.join("Deletion.conf");
        std::fs::write(&deletion_profile, "[Proxy]\n#!include Nodes.dconf\n[Ponte]\nclient-proxy-name = Example # keep\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let deletion = request(
            &json!({"command":"plan_file_policy_delete", "path":deletion_profile,
            "source_path":nodes, "line":2, "expected_raw_line":"Example = direct\n"})
            .to_string(),
        )
        .unwrap();
        assert_eq!(deletion["declarations_changed"], 1);
        assert_eq!(deletion["references_changed"], 1);
        assert_eq!(deletion["documents"].as_array().unwrap().len(), 2);
        assert_eq!(
            std::fs::read_to_string(&nodes).unwrap(),
            "[Proxy]\nExample = direct\n"
        );
        let keys = directory.join("Keys.dconf");
        let key_raw = "Mock = type=p12,base64=bW9jaw==,password=mock-secret\n";
        std::fs::write(&keys, format!("[Keystore]\n{key_raw}")).unwrap();
        let keystore_profile = directory.join("Keystore.conf");
        std::fs::write(
            &keystore_profile,
            "[Keystore]\n#!include Keys.dconf\n[MITM]\nca-keystore-name = Mock\n",
        )
        .unwrap();
        let key_plan = request(
            &json!({"command":"plan_file_keystore_rename", "path":keystore_profile,
            "source_path":keys, "line":2, "expected_raw_line":key_raw, "name":"Renamed"})
            .to_string(),
        )
        .unwrap();
        assert_eq!(key_plan["declarations_changed"], 1);
        assert_eq!(key_plan["references_changed"], 1);
        assert_eq!(
            std::fs::read_to_string(keys).unwrap(),
            format!("[Keystore]\n{key_raw}")
        );
        std::fs::write(&nodes, "[Proxy]\nOther = direct\n").unwrap();
        assert!(
            !request(&input).unwrap()["errors"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn mitm_composite_views_preserve_first_section_and_conditional_entries() {
        let directory = std::env::temp_dir().join(format!(
            "spike-mitm-view-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        std::fs::write(
            &path,
            "[MITM]\n#!include First.dconf, Second.dconf\n[MITM]\nh2 = true\n",
        )
        .unwrap();
        std::fs::write(
            directory.join("First.dconf"),
            "[MITM]\nh2 = false #!MACOS-ONLY\n",
        )
        .unwrap();
        std::fs::write(
            directory.join("Second.dconf"),
            "[MITM]\nhostname = *.example.test\n",
        )
        .unwrap();
        let result = request(
            &json!({"command":"file_section_source", "path":path, "section":"MITM"}).to_string(),
        )
        .unwrap();
        assert_eq!(
            result["source"],
            "[MITM]\nh2 = false #!MACOS-ONLY\nhostname = *.example.test\n[MITM]\nh2 = true\n"
        );
        let configuration = request(
            &json!({"command":"mitm_source_configuration", "source":result["source"]}).to_string(),
        )
        .unwrap();
        assert_eq!(configuration["settings"]["h2"], false);
        assert_eq!(configuration["hostnames"], json!(["*.example.test"]));
    }

    #[test]
    fn large_keystore_material_survives_the_complete_editor_request_cycle() {
        let encoded = "A".repeat(1400000);
        let source = format!(
            "[Keystore]\nMock = type=p12,base64={encoded},password=mock-secret\n[MITM]\nca-keystore-name=Mock\n"
        );
        let info =
            request(&json!({"command":"document_info","source":source}).to_string()).unwrap();
        assert_eq!(info["syntax_valid"], true);
        let entries =
            request(&json!({"command":"keystore_entries","source":source}).to_string()).unwrap();
        let definition = entries["entries"][0]["definition"].clone();
        let values =
            request(&json!({"command":"keystore_form_values","definition":definition}).to_string())
                .unwrap();
        assert_eq!(values["base64"].as_str().unwrap().len(), encoded.len());
        let updated = request(&json!({"command":"update_keystore_fields","definition":definition,"changes":{"password":"mock-new"}}).to_string()).unwrap();
        let result = request(&json!({"command":"edit_keystore_entry","source":source,"mutation":{"operation":"update","line":2,"expected_raw_line":entries["entries"][0]["raw_line"],"definition":updated}}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":result["source"]}).to_string()).is_ok());
        let oversized = "#".repeat(8 * 1024 * 1024 + 1);
        assert!(
            request(&json!({"command":"document_info","source":oversized}).to_string()).is_err()
        );
    }

    #[test]
    fn keystore_requests_preserve_private_declarations_and_validate_references() {
        let source = "[Keystore]\nMock = base64=bW9jaw==,password=mock-secret #!MACOS-ONLY # keep\n[MITM]\nca-keystore-name = mock\n";
        let entries =
            request(&json!({"command":"keystore_entries","source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"][0]["kind"], "p12");
        let definition = request(r#"{"command":"parse_keystore_definition","body":"type=p12,base64=bW9jaw==,password=mock-new"}"#).unwrap();
        let result = request(&json!({"command":"edit_keystore_entry","source":source,"mutation":{"operation":"update","line":2,"expected_raw_line":entries["entries"][0]["raw_line"],"definition":definition}}).to_string()).unwrap();
        assert!(
            result["source"]
                .as_str()
                .unwrap()
                .contains("#!MACOS-ONLY # keep")
        );
        assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":result["source"]}).to_string()).is_ok());
        assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":"[Keystore]\nMock = base64=bW9jaw==\n[MITM]\nca-keystore-name = other\n"}).to_string()).is_err());
        let directory =
            std::env::temp_dir().join(format!("spike-keystore-editor-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("Mock.conf");
        std::fs::write(&path, source).unwrap();
        assert!(
            request(&json!({"command":"file_errors","path":path}).to_string()).unwrap()["errors"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        std::fs::write(
            &path,
            source.replace(
                "Mock = base64=bW9jaw==,password=mock-secret #!MACOS-ONLY # keep\n",
                "",
            ),
        )
        .unwrap();
        assert_eq!(
            request(&json!({"command":"file_errors","path":path}).to_string()).unwrap()["errors"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        std::fs::write(
            &path,
            "[Keystore]\nMock = base64=bW9jaw==\n[Keystore]\nOther = base64=bW9jaw==\n",
        )
        .unwrap();
        let view = request(
            &json!({"command":"file_section_source","path":path,"section":"Keystore"}).to_string(),
        )
        .unwrap();
        assert_eq!(
            view["source"]
                .as_str()
                .unwrap()
                .matches("[Keystore]")
                .count(),
            2
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rewrite_form_requests_expose_fields_and_validate_serialization() {
        for (section, body) in [
            ("IP Rewrite", "2001:db8::/32 = drop"),
            (
                "URL Rewrite",
                "^https://example.test https://other.example.test 307",
            ),
            (
                "Header Rewrite",
                "http-response ^https://example.test header-replace Server Mock",
            ),
            (
                "Body Rewrite",
                "http-response ^https://example.test old new next last",
            ),
            (
                "Map Local",
                "^https://example.test data-type=text data=first data=last status-code=503",
            ),
            (
                "Port Forwarding",
                "127.0.0.1:12345 example.test:443 policy=Mock",
            ),
        ] {
            let schema =
                request(&json!({"command":"rewrite_form_schema", "section":section}).to_string())
                    .unwrap();
            assert!(!schema["fields"].as_array().unwrap().is_empty());
            let definition = request(
                &json!({"command":"parse_rewrite_form", "section":section, "body":body})
                    .to_string(),
            )
            .unwrap();
            let encoded = request(&json!({"command":"serialize_rewrite_form", "section":section, "definition":definition}).to_string()).unwrap();
            let decoded = request(
                &json!({"command":"parse_rewrite_form", "section":section, "body":encoded["body"]})
                    .to_string(),
            )
            .unwrap();
            assert_eq!(decoded, definition);
        }
        let mut definition =
            request(r#"{"command":"new_rewrite_form","section":"URL Rewrite"}"#).unwrap();
        definition["values"]["mode"] = json!("reject");
        definition["values"]["url_pattern"] = json!("^https://example.test");
        let encoded = request(&json!({"command":"serialize_rewrite_form", "section":"URL Rewrite", "definition":definition}).to_string()).unwrap();
        assert_eq!(encoded["body"], "^https://example.test _ reject");
        definition["values"]["extra"] = json!("injected");
        assert!(request(&json!({"command":"serialize_rewrite_form", "section":"URL Rewrite", "definition":definition}).to_string()).is_err());
    }

    #[test]
    fn rewrite_composite_source_views_preserve_include_order_and_repeated_blocks() {
        let directory = std::env::temp_dir().join(format!(
            "spike-rewrite-view-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let root = directory.join("Example.conf");
        for section in spike_core::profile::REWRITE_EDITOR_SECTIONS {
            std::fs::write(
                &root,
                format!(
                    "[{section}]\nfirst\n#!include Extra.dconf\n[{section}]\nlast #!MACOS-ONLY\n"
                ),
            )
            .unwrap();
            std::fs::write(
                directory.join("Extra.dconf"),
                format!("[{section}]\nmiddle\n"),
            )
            .unwrap();
            let result = request(
                &json!({"command":"file_section_source", "path":root, "section":section})
                    .to_string(),
            )
            .unwrap();
            let source = result["source"].as_str().unwrap();
            let entries = spike_core::profile::rewrite_profile_entries(source, section).unwrap();
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.body.as_str())
                    .collect::<Vec<_>>(),
                ["first", "middle", "last"]
            );
            assert_ne!(entries[0].section_line, entries[2].section_line);
            assert_eq!(entries[2].requirement.as_deref(), Some("#!MACOS-ONLY"));
        }
    }

    #[test]
    fn ip_rewrite_requests_preserve_annotations_and_use_the_shared_address_grammar() {
        let source = "[IP Rewrite]\r\n192.0.2.1 = reflect #!IOS-ONLY # keep\r\n203.0.113.0/24 = drop\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = request(
            &json!({"command":"rewrite_entries","section":"IP Rewrite","source":source})
                .to_string(),
        )
        .unwrap();
        let entry = &entries["entries"][0];
        assert_eq!(entry["requirement"], "#!IOS-ONLY");
        assert!(entry["error"].is_null());
        let changed = request(&json!({"command":"edit_rewrite_entry","source":source,"section":"IP Rewrite","mutation":{"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":"2001:db8::/32 = reject"}}).to_string()).unwrap();
        assert_eq!(
            changed["source"],
            source.replace("192.0.2.1 = reflect", "2001:db8::/32 = reject")
        );
        request(&json!({"command":"validate_section_edit","section":"IP Rewrite","original":source,"source":changed["source"]}).to_string()).unwrap();
        assert!(request(&json!({"command":"validate_section_edit","section":"IP Rewrite","original":source,"source":changed["source"].as_str().unwrap().replace("FINAL,DIRECT", "FINAL,REJECT")}).to_string()).is_err());
        assert!(request(&json!({"command":"validate_section_edit","section":"IP Rewrite","arg":"unexpected","original":source,"source":changed["source"]}).to_string()).is_err());
        for body in [
            "192.0.2.1/33 = drop",
            "2001:db8::/129 = reject",
            "192.0.2.1 = pass",
            "192.0.2.1 = reflect #!MACOS-ONLY",
        ] {
            assert!(
                request(
                    &json!({"command":"validate_rewrite_body","section":"IP Rewrite","body":body})
                        .to_string()
                )
                .is_err()
            );
        }
        let schema =
            request(r#"{"command":"rewrite_form_schema","section":"IP Rewrite"}"#).unwrap();
        assert_eq!(
            schema["fields"][1]["choices"],
            json!(["reflect", "reject", "drop"])
        );
    }

    #[test]
    fn rewrite_entries_expose_comments_and_disabled_declarations() {
        let source = "[URL Rewrite]\n^https://example.test/a _ reject # note\n# ^https://example.test/off _ reject\n# legacy\n[Rule]\nFINAL,DIRECT\n";
        let listed = request(
            &json!({"command":"rewrite_entries","source":source,"section":"URL Rewrite"})
                .to_string(),
        )
        .unwrap();
        let entries = listed["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["comment"], "note");
        assert_eq!(entries[0]["comment_delimiter"], "#");
        assert_eq!(entries[0]["disabled"], false);

        let listed = request(
            &json!({"command":"rewrite_entries","source":source,"section":"URL Rewrite","include_disabled":true})
                .to_string(),
        )
        .unwrap();
        let entries = listed["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "{entries:?}");
        let off = &entries[1];
        assert_eq!(off["disabled"], true);
        assert_eq!(off["body"], "^https://example.test/off _ reject");
        assert!(off["comment"].is_null());
        assert!(off["comment_delimiter"].is_null());

        let edit = |mutation: serde_json::Value| {
            request(&json!({"command":"edit_rewrite_entry","source":source,"section":"URL Rewrite","mutation":mutation}).to_string())
        };
        let entry = &entries[0];
        assert_eq!(
            edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":"changed"})).unwrap()["source"],
            source.replace("# note", "// changed")
        );
        assert_eq!(
            edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":null})).unwrap()["source"],
            source
        );
        assert_eq!(
            edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":""})).unwrap()["source"],
            source.replace(" # note", "")
        );
        assert!(
            edit(
                json!({"operation":"add","body":"^https://example.test/b _ reject","comment":"new"})
            )
            .unwrap()["source"]
                .as_str()
                .unwrap()
                .contains("^https://example.test/b _ reject // new\n")
        );
        assert_eq!(
            edit(json!({"operation":"set_enabled","line":off["line"],"expected_raw_line":off["raw_line"],"enabled":true})).unwrap()["source"],
            source.replace("# ^https://example.test/off", "^https://example.test/off")
        );
        // Prose comments are not offered and cannot be restored as rules.
        assert!(
            edit(json!({"operation":"set_enabled","line":4,"expected_raw_line":"# legacy\n","enabled":true}))
                .is_err()
        );
    }

    #[test]
    fn rewrite_requests_use_engine_grammar_and_guard_physical_declarations() {
        let source = "[URL Rewrite]\r\n  ^https://example.test/old _ reject #!MACOS-ONLY # keep\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = request(
            &json!({"command":"rewrite_entries", "source":source, "section":"URL Rewrite"})
                .to_string(),
        )
        .unwrap();
        let entry = &entries["entries"][0];
        assert_eq!(entry["requirement"], "#!MACOS-ONLY");
        assert!(entry["error"].is_null());
        let edit = |mutation| {
            request(&json!({"command":"edit_rewrite_entry", "source":source, "section":"URL Rewrite", "mutation":mutation}).to_string())
        };
        let update = json!({"operation":"update", "line":entry["line"], "expected_raw_line":entry["raw_line"], "body":"^https://example.test/new _ reject"});
        assert_eq!(
            edit(update).unwrap()["source"],
            source.replace("/old", "/new")
        );
        assert!(
            edit(json!({"operation":"delete", "line":2, "expected_raw_line":"stale"})).is_err()
        );
        assert!(edit(json!({"operation":"add", "body":"^https://example.test"})).is_err());
        assert!(edit(json!({"operation":"move", "line":2, "expected_raw_line":entry["raw_line"], "direction":0})).is_err());
        assert!(request(&json!({"command":"validate_rewrite_body", "section":"Map Local", "body":"^https://example.test data-type=file data=https://example.test/mock.json"}).to_string()).is_ok());
        assert!(request(&json!({"command":"validate_rewrite_body", "section":"Port Forwarding", "body":"127.0.0.1:12345 example.test:443 policy=Mock"}).to_string()).is_ok());
        let config = request(&json!({"command":"rewrite_source_configuration", "source":"[General]\nhttp-rewrite-enabled = true\nhttp-rewrite-enabled = false #!MACOS-ONLY\n"}).to_string()).unwrap();
        assert_eq!(config["enabled"], false);
    }

    #[test]
    fn file_mitm_ca_material_resolves_local_keystore_without_inline_fallback() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ca-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        std::fs::write(
            &path,
            "[MITM]\n#!include CA.dconf\n[Keystore]\n#!include Keys.dconf\n",
        )
        .unwrap();
        std::fs::write(directory.join("CA.dconf"), "[MITM]\nca-keystore-name = mock-ca\nca-p12 = inline-mock\nca-passphrase = inline-password\n").unwrap();
        let keys = directory.join("Keys.dconf");
        std::fs::write(
            &keys,
            "[Keystore]\nMOCK-CA = type=p12,base64=bW9jaw==,password=mock-secret\n",
        )
        .unwrap();
        let input = json!({"command":"file_mitm_ca_material", "path":path}).to_string();
        let result = request(&input).unwrap();
        assert_eq!(
            result["material"],
            json!({"encoded":"bW9jaw==", "password":"mock-secret"})
        );
        std::fs::write(
            &keys,
            "[Keystore]\nMOCK-CA = type=openssh-private-key,base64=bW9jaw==\n",
        )
        .unwrap();
        assert!(request(&input).is_err());
        std::fs::write(
            &keys,
            "[Keystore]\nother = type=p12,base64=bW9jaw==,password=mock-secret\n",
        )
        .unwrap();
        assert!(request(&input).is_err());
        std::fs::write(&path, "[MITM]\nca-p12 = bW9jay1pbmxpbmU=\nca-passphrase = mock-inline\n[MITM]\nca-keystore-name = missing\n").unwrap();
        assert_eq!(
            request(&input).unwrap()["material"]["password"],
            "mock-inline"
        );
        std::fs::write(&path, "[MITM]\nhostname = *.example.test\n").unwrap();
        assert!(request(&input).unwrap()["material"].is_null());
        std::fs::write(&path, "[MITM]\nca-p12 = bW9jay1pbmxpbmU=\nca-passphrase = mock-inline\n#!include https://example.test/ca.conf\n").unwrap();
        assert!(request(&input).is_err());
        let material = spike_core::runtime::MitmCaMaterial {
            encoded: "mock-encoded".into(),
            password: "mock-secret".into(),
        };
        let debug = format!("{material:?}");
        assert!(!debug.contains("mock-encoded"));
        assert!(!debug.contains("mock-secret"));
    }

    #[test]
    fn generated_mitm_ca_round_trips_through_inspection() {
        let generated = request(r#"{"command":"generate_mitm_ca"}"#).unwrap();
        let inspected = request(
            &json!({"command":"inspect_mitm_ca", "material":generated["material"]}).to_string(),
        )
        .unwrap();
        assert_eq!(inspected["certificate"], generated["certificate"]);
        assert!(
            request(
                &json!({"command":"inspect_mitm_ca", "material":{
                    "encoded":generated["material"]["encoded"], "password":"mock-pass"}})
                .to_string(),
            )
            .is_err()
        );
    }

    #[test]
    fn mitm_source_configuration_shares_runtime_defaults_and_value_precedence() {
        let result = request(&json!({"command":"mitm_source_configuration", "source":
            "[MITM]\nh2 = on\nH2 = false #!MACOS-ONLY\nhostname = *.example.test, api.example.test // keep\nhostname-disabled = api.example.test\nca-passphrase = mock-secret\n"}).to_string()).unwrap();
        assert_eq!(result["settings"]["h2"], false);
        assert_eq!(result["settings"]["enabled"], true);
        assert_eq!(result["settings"]["auto_quic_block"], true);
        assert_eq!(result["settings"]["ca_passphrase"], "mock-secret");
        assert_eq!(
            result["hostnames"],
            json!(["*.example.test", "api.example.test"])
        );
        assert_eq!(result["disabled_hostnames"], json!(["api.example.test"]));
        let result = request(
            &json!({"command":"mitm_source_configuration", "source":"[Rule]\nFINAL,DIRECT"})
                .to_string(),
        )
        .unwrap();
        assert!(result["settings"].is_null());
    }

    #[test]
    fn wireguard_block_requests_keep_edits_scoped_and_reject_mixed_forms() {
        let source = "[WireGuard shared] # first\r\nmtu = 1280\r\n[WireGuard shared] # second\r\nmtu = 1400\r\n";
        let read = request(&json!({"command":"wireguard_blocks", "source":source, "name":"shared", "fragment":true}).to_string()).unwrap();
        assert_eq!(read["blocks"].as_array().unwrap().len(), 2);
        assert_eq!(read["blocks"][1]["header_line"], 3);
        assert!(read["blocks"][0].get("start").is_none());
        let mut update = json!({"command":"update_wireguard_source", "source":source, "name":"shared", "fragment":true, "changes":[], "declarations":[], "blocks":[{
            "header_line":3, "expected_header_raw":read["blocks"][1]["header_raw"], "changes":[{"key":"mtu", "expected_value":"1400", "value":"1420"}], "declarations":[]
        }]});
        assert_eq!(
            request(&update.to_string()).unwrap()["source"],
            source.replace("1400", "1420")
        );
        update["changes"] = json!([{"key":"mtu", "expected_value":"1280", "value":"1300"}]);
        assert!(request(&update.to_string()).is_err());
        update["changes"] = json!([]);
        update["blocks"][0]["source"] = json!("client-supplied-source");
        assert!(request(&update.to_string()).is_err());
    }

    #[test]
    fn wireguard_form_requests_validate_runtime_parameters_and_keep_source_boundaries() {
        let detached =
            "[WireGuard test]\nmtu = 1280\n#!include https://nodes.example.test/tunnel\n";
        assert!(
            request(
                &json!({"command":"wireguard_entries","source":detached,"name":"test"}).to_string()
            )
            .is_err()
        );
        let fragment = request(
            &json!({"command":"wireguard_entries","source":detached,"name":"test","fragment":true})
                .to_string(),
        )
        .unwrap();
        assert_eq!(fragment["entries"].as_array().unwrap().len(), 1);
        let key = "01".repeat(32);
        let source = format!(
            "[WireGuard first]\r\nmtu = 1200\r\n[WireGuard test]\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\nmtu = 1280 # keep\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820) #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT"
        );
        let schema = request(r#"{"command":"wireguard_schema"}"#).unwrap();
        assert_eq!(schema["fields"][0]["sensitive"], true);
        assert!(
            schema["peer_fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["key"] == "preshared-key" && field["sensitive"] == true)
        );
        let entries = request(
            &json!({"command":"wireguard_entries","source":source,"name":"test"}).to_string(),
        )
        .unwrap();
        assert_eq!(entries["entries"].as_array().unwrap().len(), 4);
        let peer = entries["entries"][3]["value"].as_str().unwrap();
        let peers =
            request(&json!({"command":"parse_wireguard_peers","value":peer}).to_string()).unwrap();
        let serialized = request(
            &json!({"command":"serialize_wireguard_peers","peers":peers["peers"]}).to_string(),
        )
        .unwrap();
        assert_eq!(
            request(
                &json!({"command":"parse_wireguard_peers","value":serialized["value"]}).to_string()
            )
            .unwrap(),
            peers
        );
        let change = json!({"key":"mtu","expected_value":"1280","value":"1300"});
        let update = json!({"command":"update_wireguard_source","source":source,"name":"test","changes":[change],"declarations":[]});
        let updated = request(&update.to_string()).unwrap()["source"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(updated, source.replacen("1280", "1300", 1));
        let boundary = json!({"command":"validate_section_edit","original":source,"source":updated,"section":"WireGuard","arg":"test"});
        request(&boundary.to_string()).unwrap();
        let mut tampered = boundary.clone();
        tampered["source"] = json!(updated.replace("mtu = 1200", "mtu = 1100"));
        assert!(request(&tampered.to_string()).is_err());
        let mut invalid = update.clone();
        invalid["changes"][0]["value"] = json!("mock-secret");
        let error = request(&invalid.to_string()).unwrap_err().to_string();
        assert!(!error.contains("mock-secret"));
        let mut stale = update;
        stale["changes"][0]["expected_value"] = json!("1200");
        assert!(request(&stale.to_string()).is_err());
    }

    #[test]
    fn wireguard_named_source_view_selects_exact_detached_section() {
        let directory = std::env::temp_dir().join(format!(
            "spike-wireguard-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let root = directory.join("profile.conf");
        let detached = directory.join("wireguard.conf");
        let fragment = "[WireGuard second]\nmtu = 1280\n";
        let update = json!({"command":"update_wireguard_source","source":fragment,"name":"second","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[],"fragment":true});
        let result = request(&update.to_string()).unwrap();
        assert_eq!(result["source"], fragment.replace("1280", "1300"));
        let mut complete = update;
        complete["fragment"] = json!(false);
        assert!(request(&complete.to_string()).is_err());
        let key = "01".repeat(32);
        std::fs::write(&root, format!("[WireGuard second]\nprivate-key = {key}\nself-ip = 192.0.2.2\n#!include wireguard.conf\n")).unwrap();
        std::fs::write(&detached, format!("[WireGuard second]\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n")).unwrap();
        let validate = json!({"command":"validate_wireguard_file","path":root,"name":"second"});
        assert_eq!(request(&validate.to_string()).unwrap()["valid"], true);
        std::fs::write(&detached, fragment).unwrap();
        assert!(request(&validate.to_string()).is_err());
        std::fs::write(&root, "[WireGuard first]\nmtu = 1200\n[WireGuard second]\n#!include wireguard.conf\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&detached, "[WireGuard second]\nmtu = 1280 #!MACOS-ONLY\n").unwrap();
        let result = request(&json!({"command":"file_section_source","path":root,"section":"WireGuard","arg":"second"}).to_string()).unwrap();
        assert_eq!(
            result["source"],
            "[WireGuard second]\nmtu = 1280 #!MACOS-ONLY\n"
        );
        let metadata = request(
            &json!({"command":"document_info","source":std::fs::read_to_string(&root).unwrap()})
                .to_string(),
        )
        .unwrap();
        assert_eq!(metadata["sections"][0]["arg"], "first");
        assert_eq!(metadata["sections"][1]["arg"], "second");
        assert!(
            request(
                &json!({"command":"file_section_source","path":root,"section":"WireGuard"})
                    .to_string()
            )
            .is_err()
        );
    }

    #[test]
    fn first_named_section_preserves_comment_only_sources() {
        for source in ["", "# keep", "# keep\r\n", "# keep\n"] {
            let change = json!({"key":"mtu","expected_value":"","value":"1280"});
            let changes =
                serde_json::from_value::<Vec<spike_core::profile::ProfileValueChange>>(json!([
                    change
                ]))
                .unwrap();
            let updated =
                spike_core::profile::update_wireguard_profile_values(source, "new", &changes)
                    .unwrap();
            request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"WireGuard","arg":"new"}).to_string()).unwrap();
            assert!(updated.starts_with(source));
            let tampered = updated.replacen("# keep", "# changed", 1);
            if !source.is_empty() {
                assert!(request(&json!({"command":"validate_section_edit","original":source,"source":tampered,"section":"WireGuard","arg":"new"}).to_string()).is_err());
            }
        }
    }

    #[test]
    fn mitm_source_requests_preserve_annotations_and_mask_sensitive_schema_fields() {
        let schema = request(r#"{"command":"mitm_schema"}"#).unwrap();
        let fields = schema["fields"].as_array().unwrap();
        assert_eq!(fields.len(), spike_core::profile::MITM_EDITOR_KEYS.len());
        for key in ["ca-p12", "ca-passphrase"] {
            assert_eq!(
                fields.iter().find(|field| field["key"] == key).unwrap()["sensitive"],
                true
            );
        }
        let source = "[MITM]\r\nh2 = false #!MACOS-ONLY\r\nhostname = *.example.test // keep\r\n";
        let entries =
            request(&json!({"command":"mitm_entries", "source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"][0]["requirement"], "#!MACOS-ONLY");
        let input = json!({"command":"update_mitm_entry_values", "source":source,
            "changes":[{"line":2,"expected_raw_line":"h2 = false #!MACOS-ONLY\r\n","value":"true"}]});
        assert_eq!(
            request(&input.to_string()).unwrap()["source"],
            source.replace("false", "true")
        );
        let input = json!({"command":"update_mitm_values", "source":source,
            "changes":[{"key":"hostname","expected_value":"*.example.test","value":"api.example.test"}]});
        assert_eq!(
            request(&input.to_string()).unwrap()["source"],
            source.replace("*.example.test", "api.example.test")
        );
        let input = json!({"command":"update_mitm_values", "source":source,
            "changes":[{"key":"h2","expected_value":"false","value":"true"}]});
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn general_source_requests_preserve_comments_and_guard_changed_values() {
        let source = "[General]\r\nDNS-Server = system # keep\r\n[Rule]\r\nFINAL,DIRECT";
        let entries =
            request(&json!({ "command": "general_entries", "source": source }).to_string())
                .unwrap();
        assert_eq!(entries["entries"][0]["value"], "system");
        assert_eq!(
            entries["entries"][0]["raw_line"],
            "DNS-Server = system # keep\r\n"
        );
        let change =
            json!({ "key": "dns-server", "expected_value": "system", "value": "192.0.2.53" });
        let mut input =
            json!({ "command": "update_general_values", "source": source, "changes": [change] });
        assert_eq!(
            request(&input.to_string()).unwrap()["source"],
            source.replace("system", "192.0.2.53")
        );
        input["changes"][0]["expected_value"] = json!("changed");
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn general_listener_lists_validate_and_preserve_physical_source() {
        let source = "[General]\r\nHTTP-Listen = 127.0.0.1:18080 # keep\r\nsocks5-listen = [::1]:18081 #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT";
        let value = "127.0.0.1:18080,[::1]:18082";
        assert!(request(&json!({"command":"validate_general_values", "source":source, "values":{"http-listen":value}}).to_string()).is_ok());
        let result = request(
            &json!({"command":"update_general_values", "source":source,
            "changes":[{"key":"http-listen", "expected_value":"127.0.0.1:18080", "value":value}]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(result["source"], source.replace("127.0.0.1:18080", value));
        for invalid in [
            "127.0.0.1:18080,",
            "127.0.0.1:18080,proxy.example.test:18081",
            "mock-secret@proxy.example.test:18080",
        ] {
            let error = request(
                &json!({"command":"validate_general_values", "source":source,
                "values":{"http-listen":invalid}})
                .to_string(),
            )
            .unwrap_err()
            .to_string();
            assert!(!error.contains("mock-secret"));
        }
        assert!(
            request(
                &json!({"command":"validate_general_values", "source":source,
            "values":{"socks5-listen":"[::1]:18081,127.0.0.1:18083"}})
                .to_string()
            )
            .is_err()
        );
    }

    #[test]
    fn general_entry_requests_update_one_conditional_declaration() {
        let source = "[General]\nipv6 = false #!MACOS-ONLY\nipv6 = false #!IOS-ONLY\n";
        let mut input = json!({"command": "update_general_entry_values", "source": source,
            "changes": [{"line": 3, "expected_raw_line": "ipv6 = false #!IOS-ONLY\n", "value": "true"}]});
        assert_eq!(
            request(&input.to_string()).unwrap()["source"],
            source.replace("false #!IOS-ONLY", "true #!IOS-ONLY")
        );
        input["changes"][0]["line"] = json!(2);
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn general_form_validation_preserves_conditional_and_repeated_declarations() {
        for source in [
            "[General]\nipv6 = false #!MACOS-ONLY\n",
            "[General]\n#!REQUIREMENT CORE_VERSION>=22 ipv6 = false\n",
            "[General]\nipv6 = false\nIPV6 = true\n",
        ] {
            assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"ipv6":"true"} }).to_string()).is_err());
            assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"loglevel":"info"} }).to_string()).is_ok());
        }
    }

    #[test]
    fn general_service_preview_returns_source_feedback_without_credentials() {
        let input = json!({ "command": "general_service_preview", "source": "[General]\nhttp-api=mock-secret@6159\nexternal-controller-access=mock-controller@6170\nhttp-api-web-dashboard=true\n" });
        let result = request(&input.to_string()).unwrap();
        assert_eq!(
            result,
            json!({"state":"ready", "listener_source":"http-api", "notices":["http_api_overrides_controller"]})
        );
        assert!(!result.to_string().contains("mock-secret"));
        for (source, expected) in [
            (
                "[General]\nhttp-api-tls=true\nhttp-api-web-dashboard=true\n",
                json!({"state":"ready", "listener_source":null, "notices":["dashboard_needs_listener", "tls_needs_listener"]}),
            ),
            (
                "[General]\n#!include https://config.example.test/mock-secret\n",
                json!({"state":"needs_sources", "listener_source":null, "notices":[]}),
            ),
            (
                "[General]\nhttp-api=mock-secret@invalid\n",
                json!({"state":"invalid_values", "listener_source":null, "notices":[]}),
            ),
            (
                "[General]\nhttp-api=6159 #!MACOS-ONLY\n",
                json!({"state":"needs_declarations", "listener_source":null, "notices":[]}),
            ),
        ] {
            assert_eq!(
                request(&json!({"command":"general_service_preview", "source":source}).to_string())
                    .unwrap(),
                expected
            );
        }
        let error = request(
            &json!({"command":"general_service_preview", "source":"mock-secret"}).to_string(),
        )
        .unwrap_err()
        .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(
            request(
                &json!({"command":"general_service_preview", "source":"", "unexpected":true})
                    .to_string()
            )
            .is_err()
        );
    }

    #[test]
    fn general_listener_migration_is_a_source_only_roundtrip() {
        let result = request(&json!({"command":"migrate_general_proxy_listeners", "source":"[General]\nhttp-port=18080 # keep\n", "mixed_port_override":18081}).to_string()).unwrap();
        assert_eq!(result["source"], "[General]\n# keep\nhttp-listen = 18080\n");
        let source = "[General]\ninterface=127.0.0.1\nport=18080\n";
        let result = request(
            &json!({"command":"migrate_general_proxy_listeners", "source":source}).to_string(),
        )
        .unwrap();
        assert_eq!(
            result["source"],
            "[General]\nhttp-listen = 127.0.0.1:18080\n"
        );
        assert!(request(&json!({"command":"migrate_general_proxy_listeners", "source":source, "unexpected":true}).to_string()).is_err());
        let source = "[General]\ninterface=127.0.0.2\nport=18080\n";
        let result = request(&json!({"command":"migrate_general_proxy_listeners", "source":source, "mixed_port_override":18081}).to_string()).unwrap();
        assert_eq!(result["source"], source);
        let result = request(
            &json!({"command":"migrate_general_proxy_listeners", "source":source}).to_string(),
        )
        .unwrap();
        assert_ne!(result["source"], source);
    }

    #[test]
    fn general_service_preview_reports_public_proxy_access_without_credentials() {
        let result = request(&json!({"command":"general_service_preview", "source":
            "[General]\nhttp-api=mock-secret@6159\nhttp-listen=0.0.0.0:18080\nwifi-access-http-auth=mock-user:mock-password\n"
        }).to_string()).unwrap();
        assert_eq!(
            result,
            json!({"state":"ready", "listener_source":"http-api", "notices":["public_proxy_needs_access_guard"]})
        );
        assert!(!result.to_string().contains("mock-"));
    }

    #[test]
    fn proxy_listener_editor_roundtrips_physical_entries() {
        for protocol in ["HTTP", "SOCKS5"] {
            let baseline = " 127.0.0.1, [::0001]:18080 , 18081,127.0.0.1 ";
            let parsed = request(
                &json!({"command":"proxy_listen_entries", "protocol":protocol, "value":baseline})
                    .to_string(),
            )
            .unwrap();
            assert_eq!(
                parsed["addresses"],
                json!(["127.0.0.1", "[::0001]:18080", "18081", "127.0.0.1"])
            );
            let unchanged = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":protocol, "baseline":baseline, "addresses":parsed["addresses"]}).to_string()).unwrap();
            assert_eq!(unchanged["value"], baseline);
            let empty = request(
                &json!({"command":"proxy_listen_entries", "protocol":protocol, "value":""})
                    .to_string(),
            )
            .unwrap();
            assert_eq!(empty["addresses"], json!([]));
            let removed = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":protocol, "baseline":baseline, "addresses":[]}).to_string()).unwrap();
            assert_eq!(removed["value"], "");
        }
    }

    #[test]
    fn proxy_listener_editor_rejects_invalid_rows_without_echoing_input() {
        for address in [
            "",
            "127.0.0.1,127.0.0.2",
            "127.0.0.1\n",
            "proxy.example.test",
            "mock-secret@127.0.0.1",
        ] {
            let error = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":"HTTP", "baseline":"", "addresses":[address]}).to_string()).unwrap_err().to_string();
            assert!(!error.contains("mock-secret"));
            assert!(!error.contains("proxy.example.test"));
        }
        for input in [
            json!({"command":"proxy_listen_entries", "protocol":"HTTP", "value":"127.0.0.1,"}),
            json!({"command":"proxy_listen_entries", "protocol":"HTTP", "value":"", "unexpected":true}),
            json!({"command":"proxy_listen_entries", "protocol":"http", "value":""}),
        ] {
            assert!(request(&input.to_string()).is_err());
        }
    }

    #[test]
    fn proxy_listener_remote_access_updates_only_physical_endpoints() {
        let state = request(&json!({"command":"proxy_listener_remote_access", "protocol":"HTTP", "value":"mock-secret@127.0.0.1:18080"}).to_string()).unwrap();
        assert_eq!(state, json!({"state":"disabled"}));
        for protocol in ["HTTP", "SOCKS5"] {
            let baseline = "127.0.0.2:18080, [::1]";
            assert_eq!(request(&json!({"command":"proxy_listener_remote_access", "protocol":protocol, "value":baseline}).to_string()).unwrap()["state"], "disabled");
            let updated = request(&json!({"command":"set_proxy_listener_remote_access", "protocol":protocol, "baseline":baseline, "enabled":true}).to_string()).unwrap();
            assert_eq!(updated["value"], "0.0.0.0:18080, [::]");
            assert_eq!(request(&json!({"command":"proxy_listener_remote_access", "protocol":protocol, "value":updated["value"]}).to_string()).unwrap()["state"], "enabled");
            assert_eq!(request(&json!({"command":"set_proxy_listener_remote_access", "protocol":protocol, "baseline":"", "enabled":true}).to_string()).unwrap()["value"], "");
        }
        assert_eq!(request(&json!({"command":"set_proxy_listener_remote_access", "protocol":"HTTP", "baseline":"mock-secret@127.0.0.1:18080", "enabled":true}).to_string()).unwrap()["value"], "mock-secret@0.0.0.0:18080");
        for value in [
            json!({"command":"set_proxy_listener_remote_access", "protocol":"SOCKS5", "baseline":"mock-secret@127.0.0.1", "enabled":true}),
            json!({"command":"set_proxy_listener_remote_access", "protocol":"HTTP", "baseline":"", "enabled":true, "unexpected":true}),
        ] {
            let error = request(&value.to_string()).unwrap_err().to_string();
            assert!(!error.contains("mock-secret"));
        }
    }

    #[test]
    fn general_proxy_editor_accepts_complete_startup_port_context() {
        let source = "[General]\nhttp-listen=mock-secret@0.0.0.0:18080\n";
        assert_eq!(
            request(&json!({"command":"general_proxy_remote_access", "source":source}).to_string())
                .unwrap()["startup_needs_access_guard"],
            false
        );
        let overrides = json!({"http_port":18083,"socks_port":18084});
        assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source,"startup_overrides":overrides}).to_string()).unwrap()["startup_needs_access_guard"], true);
        let local = request(&json!({"command":"set_general_proxy_remote_access", "source":source,"startup_overrides":overrides,"enabled":false}).to_string()).unwrap();
        assert_eq!(local["source"], source.replace("0.0.0.0", "127.0.0.1"));
        assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":local["source"],"startup_overrides":overrides}).to_string()).unwrap()["startup_needs_access_guard"], false);
        let legacy = "[General]\ninterface=127.0.0.2\nhttp-port=18080\n";
        assert_eq!(request(&json!({"command":"migrate_general_proxy_listeners", "source":legacy,"mixed_port_override":18082,"startup_overrides":overrides}).to_string()).unwrap()["source"], legacy);
        assert!(request(&json!({"command":"general_proxy_remote_access", "source":source,"startup_overrides":{"proxy_auth":"mock-secret"}}).to_string()).is_err());
    }

    #[test]
    fn general_proxy_remote_access_uses_source_and_startup_guards() {
        let source = "[General]\nhttp-listen=mock-secret@127.0.0.1:18080 # keep\nsocks5-listen=[::1]\nproxy-restricted-to-lan=true\n";
        assert_eq!(
            request(&json!({"command":"general_proxy_remote_access", "source":source}).to_string())
                .unwrap(),
            json!({"state":"disabled", "editable":true, "startup_needs_access_guard":false, "unavailable_reason":null})
        );
        let updated = request(
            &json!({"command":"set_general_proxy_remote_access", "source":source, "enabled":true})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            updated["source"],
            source
                .replace("127.0.0.1", "0.0.0.0")
                .replace("[::1]", "[::]")
        );
        assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source, "mixed_port_override":18081}).to_string()).unwrap()["editable"], true);
        assert_eq!(request(&json!({"command":"set_general_proxy_remote_access", "source":source, "mixed_port_override":18081, "enabled":true}).to_string()).unwrap(), updated);
        assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source.replace(" # keep", " #!MACOS-ONLY")}).to_string()).unwrap(), json!({"state":null,"editable":false,"startup_needs_access_guard":false,"unavailable_reason":"needs_declarations"}));
    }

    #[test]
    fn proxy_listener_fields_keep_credentials_separate_and_preserve_original_tokens() {
        let baseline = " mock-user:mock-pass@[::0001]:18080, mock-secret@18081 ";
        let mut parsed = request(
            &json!({"command":"proxy_listener_fields", "protocol":"HTTP", "value":baseline})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            parsed["listeners"][0],
            json!({"address":"[::0001]:18080", "credential":"mock-user:mock-pass"})
        );
        let unchanged = request(&json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":baseline, "listeners":parsed["listeners"]}).to_string()).unwrap();
        assert_eq!(unchanged["value"], baseline);
        parsed["listeners"][0]["credential"] = json!("mock-updated");
        let updated = request(&json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":baseline, "listeners":parsed["listeners"]}).to_string()).unwrap();
        assert_eq!(
            updated["value"],
            "mock-updated@[::0001]:18080, mock-secret@18081"
        );
        for protocol in ["HTTP", "SOCKS5"] {
            assert_eq!(
                request(
                    &json!({"command":"proxy_listener_fields", "protocol":protocol, "value":""})
                        .to_string()
                )
                .unwrap()["listeners"],
                json!([])
            );
            assert_eq!(request(&json!({"command":"serialize_proxy_listener_fields", "protocol":protocol, "baseline":"127.0.0.1", "listeners":[]}).to_string()).unwrap()["value"], "");
        }
    }

    #[test]
    fn proxy_listener_fields_reject_invalid_and_socks_credentials_without_echoing_values() {
        for input in [
            json!({"command":"proxy_listener_fields", "protocol":"SOCKS5", "value":"mock-secret@127.0.0.1"}),
            json!({"command":"serialize_proxy_listener_fields", "protocol":"SOCKS5", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret"}]}),
            json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret # comment"}]}),
            json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret", "unexpected":true}]}),
        ] {
            assert!(
                !request(&input.to_string())
                    .unwrap_err()
                    .to_string()
                    .contains("mock-secret")
            );
        }
    }

    #[test]
    fn controller_editor_values_roundtrip_and_reject_ambiguous_input() {
        for (value, host, port, password) in [
            ("6159", "127.0.0.1", "6159", ""),
            ("mock-pass@127.0.0.1:6159", "127.0.0.1", "6159", "mock-pass"),
            ("mock-pass@[::1]:6159", "[::1]", "6159", "mock-pass"),
        ] {
            let parsed = request(
                &json!({ "command": "parse_controller_access", "value": value }).to_string(),
            )
            .unwrap();
            assert_eq!(
                parsed["access"],
                json!({ "host": host, "port": port, "password": password })
            );
            let serialized = request(&json!({ "command": "serialize_controller_access", "host": host, "port": port, "password": password }).to_string()).unwrap();
            let reparsed = request(
                &json!({ "command": "parse_controller_access", "value": serialized["value"] })
                    .to_string(),
            )
            .unwrap();
            assert_eq!(parsed, reparsed);
        }
        assert!(
            request(r#"{"command":"parse_controller_access","value":""}"#).unwrap()["access"]
                .is_null()
        );
        assert!(request(r#"{"command":"parse_controller_access","value":"invalid"}"#).is_err());
        for (host, port, password) in [
            ("127.0.0.1", "0", "mock-pass"),
            ("127.0.0.1", "65536", "mock-pass"),
            ("127.0.0.1", "invalid", "mock-pass"),
            ("127.0.0.1", "6159", "mock@pass"),
            ("127.0.0.1", "6159", "mock\npass"),
            ("127.0.0.1", "6159", "mock # comment"),
            ("127.0.0.1\nhttp-api-tls=true", "6159", "mock-pass"),
        ] {
            let error = request(&json!({ "command": "serialize_controller_access", "host": host, "port": port, "password": password }).to_string()).unwrap_err().to_string();
            assert!(!error.contains(password));
            assert!(!error.contains(host));
        }
    }

    #[test]
    fn general_schema_matches_core_types_and_declared_capabilities() {
        let result = request(r#"{"command":"general_schema"}"#).unwrap();
        let fields = result["fields"].as_array().unwrap();
        assert_eq!(fields.len(), GENERAL_KEYS.len());
        for spec in GENERAL_KEYS {
            let field = fields
                .iter()
                .find(|field| field["key"] == spec.name)
                .unwrap();
            assert!(field["status"].is_string());
            assert!(field["reason"].is_string());
        }
        assert_eq!(
            fields
                .iter()
                .find(|field| field["key"] == "loglevel")
                .unwrap()["choices"],
            json!(["verbose", "info", "notify", "warning"])
        );
        assert_eq!(
            fields
                .iter()
                .find(|field| field["key"] == "debug-cpu-usage")
                .unwrap()["status"],
            "parse-only"
        );
        for values in [
            json!({"ipv6":"invalid"}),
            json!({"test-timeout":"five"}),
            json!({"loglevel":"invalid"}),
            json!({"unknown":"true"}),
        ] {
            assert!(
                request(
                    &json!({ "command": "validate_general_values", "values": values }).to_string()
                )
                .is_err()
            );
        }
        assert!(request(&json!({ "command": "validate_general_values", "values": { "ipv6":"false", "loglevel":"notify", "test-timeout":"5", "dns-server":"" } }).to_string()).is_ok());
    }

    #[test]
    fn managed_linked_edit_requests_keep_target_local_and_reject_stale_metadata() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
        let editable = json!([{"name":"Proxy", "arg":null}]);
        let plan = request(&json!({"command":"linked_document_edit_plan", "source":source, "editable_sections":editable}).to_string()).unwrap();
        assert_eq!(plan["sections"].as_array().unwrap().len(), 2);
        assert_eq!(plan["editable_sections"], editable);
        assert!(request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":editable, "editable_sections":editable}).to_string()).is_err());
        let copy = request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Rule","arg":null}], "editable_sections":editable}).to_string()).unwrap();
        assert!(
            copy["source"]
                .as_str()
                .unwrap()
                .contains("[Proxy]\nOne = direct\n")
        );
        assert!(request(&json!({"command":"linked_document_edit_plan", "source":"[Proxy]\nOne = direct\n", "editable_sections":editable}).to_string()).is_err());
    }

    #[test]
    fn cached_section_validation_requests_apply_typed_checks_and_bind_dependencies() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-section-check-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let local = directory.join("Fields.conf");
        let cache = directory.join("cache");
        std::fs::write(
            &path,
            "[Testing]\ndownload-concurrency = 4\n#!include Fields.conf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(&local, "[Testing]\nupload-size-limit = 8MiB\n").unwrap();
        let mut input = json!({"command":"validate_cached_section", "path":path,
            "cache_dir":cache,"section":"Testing"});
        let checked = request(&input.to_string()).unwrap();
        assert_eq!(checked["valid"], true);
        input["expected_binding"] = checked["binding"].clone();
        request(&input.to_string()).unwrap();
        std::fs::write(&local, "[Testing]\ndownload-concurrency = 3\n").unwrap();
        assert!(request(&input.to_string()).is_err());
        input.as_object_mut().unwrap().remove("expected_binding");
        assert_eq!(
            request(&input.to_string()).unwrap_err().to_string(),
            "Cached section configuration is invalid"
        );
        input["arg"] = json!("Unexpected");
        assert!(request(&input.to_string()).is_err());
        let namespace = json!({"command":"file_editor_namespace_info", "path":path});
        assert_eq!(
            request(&namespace.to_string()).unwrap()["requires_cached_validation"],
            false
        );
        std::fs::write(
            &local,
            "[Testing]\n#!include http://127.0.0.1:9/fields?token=mock-secret\n",
        )
        .unwrap();
        let classified = request(&namespace.to_string()).unwrap();
        assert_eq!(classified["requires_cached_validation"], true);
        assert!(!classified.to_string().contains("mock-secret"));
        assert!(!cache.exists());
    }

    #[test]
    fn cached_document_edit_requests_preserve_guarded_dependencies_and_hide_errors() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-edit-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let cache = directory.join("cache");
        std::fs::write(&path, "[Rule]\nFINAL,Missing\n").unwrap();
        let mut input = json!({"command":"validate_cached_document_edit", "path":path,
            "cache_dir":cache, "edited_paths":[path]});
        let before = request(&input.to_string()).unwrap();
        assert!(!before.to_string().contains("Missing"));
        input["expected_guard"] = before["guard_binding"].clone();
        input["allowed_error_ids"] = before["error_ids"].clone();
        std::fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let after = request(&input.to_string()).unwrap();
        assert_eq!(after["error_ids"], json!([]));
        std::fs::write(&path, "[Rule]\nFINAL,OtherMissing\n").unwrap();
        let error = request(&input.to_string()).unwrap_err().to_string();
        assert!(!error.contains("OtherMissing"));
        assert!(!cache.exists());
        input.as_object_mut().unwrap().remove("allowed_error_ids");
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn cached_rename_requests_bind_plans_and_reject_stale_sources() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-cached-rename-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let cache = directory.join("cache");
        let source = "[Proxy]\nOld = direct\n[Rule]\nFINAL,Old\n";
        std::fs::write(&path, source).unwrap();
        let mut input = json!({"command":"plan_cached_file_entry_rename", "path":path,
            "source_path":path, "cache_dir":cache, "line":2,
            "expected_raw_line":"Old = direct\n", "name":"New"});
        let plan = request(&input.to_string()).unwrap();
        assert_eq!(plan["declarations_changed"], 1);
        assert_eq!(plan["references_changed"], 1);
        assert!(plan["namespace_binding"].is_string());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
        input["expected_binding"] = plan["namespace_binding"].clone();
        std::fs::write(&path, format!("{source}# changed\n")).unwrap();
        assert!(
            request(&input.to_string())
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
    }

    #[test]
    fn cached_file_rename_requests_roundtrip_large_bound_plans_and_reject_tampering() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-cached-file-rename-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Old.conf");
        let cache = directory.join("cache");
        let source = format!("{}[Rule]\nFINAL,DIRECT\n", "# keep\n".repeat(80_000));
        std::fs::write(&path, &source).unwrap();
        let plan = request(
            &json!({"command":"plan_cached_profile_rename", "directory":directory,
            "path":path,"name":"New","protected_paths":[],"cache_dir":cache})
            .to_string(),
        )
        .unwrap();
        assert_eq!(plan["namespace_bindings"].as_object().unwrap().len(), 1);
        let mut validation = json!({"command":"validate_cached_profile_rename_plan","cache_dir":cache,
            "protected_paths":[],"plan":plan});
        assert!(validation.to_string().len() > 1024 * 1024);
        assert_eq!(request(&validation.to_string()).unwrap()["valid"], true);
        validation["plan"]["plan"]["documents"][0]["source"] = "[Rule]\nFINAL,REJECT\n".into();
        assert!(request(&validation.to_string()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!directory.join("New.conf").exists());
        assert!(!cache.exists());
        let plan = validation["plan"].clone();
        let mut plan = plan;
        plan["plan"]["documents"][0]["source"] = source.into();
        let destination = std::path::PathBuf::from(plan["plan"]["destination"].as_str().unwrap());
        std::fs::rename(&path, &destination).unwrap();
        let identity = plan["plan"]["documents"][0]["fingerprint"]["identity"].clone();
        let post = json!({"command":"validate_cached_profile_rename_result", "cache_dir":cache,
            "plan":plan, "identities":{destination.to_string_lossy().to_string():identity}});
        assert!(post.to_string().len() > 1024 * 1024);
        assert_eq!(request(&post.to_string()).unwrap()["valid"], true);
        let mut stale = post;
        stale["identities"] = json!({});
        assert!(request(&stale.to_string()).is_err());
        assert!(!cache.exists());
    }

    #[test]
    fn cached_delete_requests_bind_plans_without_writes_and_reject_stale_sources() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-cached-delete-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Example.conf");
        let cache = directory.join("cache");
        let source = "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old\nserver-proxy-name = DIRECT,Old\n";
        std::fs::write(&path, source).unwrap();
        let mut input = json!({"command":"plan_cached_file_policy_delete", "path":path,
            "source_path":path,"cache_dir":cache,"line":2,"expected_raw_line":"Old = direct\n"});
        let plan = request(&input.to_string()).unwrap();
        assert_eq!(plan["declarations_changed"], 1);
        assert_eq!(plan["references_changed"], 2);
        assert!(plan["namespace_binding"].is_string());
        assert!(
            !plan["documents"][0]["source"]
                .as_str()
                .unwrap()
                .contains("Old")
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(!cache.exists());
        input["expected_binding"] = plan["namespace_binding"].clone();
        std::fs::write(&path, format!("{source}# changed\n")).unwrap();
        assert!(
            request(&input.to_string())
                .unwrap_err()
                .to_string()
                .contains("changed")
        );
        input.as_object_mut().unwrap().remove("expected_binding");
        std::fs::write(&path, format!("{source}[Rule]\nFINAL,Old\n")).unwrap();
        let error = request(&input.to_string()).unwrap_err().to_string();
        assert!(error.contains("Delete is unavailable"));
        assert!(!error.contains("Old"));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{source}[Rule]\nFINAL,Old\n")
        );
    }

    #[test]
    fn managed_linked_initialization_request_publishes_a_bound_cache_without_fetching() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-linked-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let original = directory.join("Original.conf");
        let candidate = directory.join("Linked.conf");
        let cache = directory.join("cache");
        let source = "#!MANAGED-CONFIG https://config.example.test/managed\n[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n";
        let selected = json!([{"name":"Rule","arg":null}]);
        let editable = json!([{"name":"General","arg":null}]);
        let copy = request(
            &json!({"command":"linked_managed_document_copy", "source":source,
            "sections":selected,"editable_sections":editable})
            .to_string(),
        )
        .unwrap();
        std::fs::write(&original, source).unwrap();
        std::fs::write(&candidate, copy["source"].as_str().unwrap()).unwrap();
        let input = json!({"command":"initialize_managed_linked_document", "original_path":original,
            "original_source":source,"candidate_path":candidate,"cache_dir":cache,
            "sections":selected,"editable_sections":editable});
        let initialized = request(&input.to_string()).unwrap();
        let checked = request(
            &json!({"command":"validate_cached_document", "path":candidate,
            "cache_dir":cache,"expected_binding":initialized["binding"]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(checked["valid"], true);
        std::fs::write(&original, source.replace("info", "debug")).unwrap();
        assert!(request(&input.to_string()).is_err());
        assert_eq!(
            std::fs::read_to_string(candidate).unwrap(),
            copy["source"].as_str().unwrap()
        );
    }

    #[test]
    #[cfg(unix)]
    fn bound_managed_linked_requests_validate_identity_and_return_both_bindings() {
        use std::os::unix::fs::MetadataExt;
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-bound-managed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let original = directory.join("Original.conf");
        let child = directory.join("Child.conf");
        let candidate = directory.join("Linked.conf");
        let cache = directory.join("cache");
        let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[Proxy]\r\n#!include Child.conf\r\n[Rule]\r\n#!include Child.conf\r\n";
        let child_source = "[Proxy]\r\nOne = direct # retained\r\n[Rule]\r\nFINAL,One\r\n";
        std::fs::write(&original, source).unwrap();
        std::fs::write(&child, child_source).unwrap();
        let checked = request(
            &json!({"command":"validate_cached_document", "path":original, "cache_dir":cache})
                .to_string(),
        )
        .unwrap();
        let input = json!({"path":original, "cache_dir":cache, "sections":[{"name":"Rule","arg":null}],
            "editable_sections":[{"name":"Proxy","arg":null}], "expected_binding":checked["binding"]});
        let preparation = json!({"command":"prepare_cached_managed_linked_copy","request":input});
        let prepared = request(&preparation.to_string()).unwrap();
        assert_eq!(prepared["binding"], checked["binding"]);
        let copied = prepared["source"].as_str().unwrap();
        assert!(copied.contains("One = direct # retained\r\n"));
        assert!(copied.contains("[Rule]\r\n#!include https://profiles.example.test/managed\r\n"));
        assert!(!cache.exists());
        let mut invalid = preparation.clone();
        invalid["request"]
            .as_object_mut()
            .unwrap()
            .remove("expected_binding");
        assert!(request(&invalid.to_string()).is_err());
        invalid = preparation.clone();
        invalid["request"]["source"] = json!("client text is not accepted");
        assert!(request(&invalid.to_string()).is_err());
        std::fs::write(&candidate, copied).unwrap();
        let metadata = std::fs::metadata(&candidate).unwrap();
        let identity = json!([metadata.dev(), metadata.ino()]);
        let initialize = json!({"command":"initialize_bound_managed_linked_document", "request":input,
            "candidate_path":candidate, "candidate_identity":identity});
        invalid = initialize.clone();
        invalid["candidate_identity"] = json!([0, 0]);
        assert!(request(&invalid.to_string()).is_err());
        let result = request(&initialize.to_string()).unwrap();
        assert_eq!(result["valid"], true);
        assert_eq!(result["cache_changed"], true);
        for (path, binding) in [
            (&original, &result["original_binding"]),
            (&candidate, &result["candidate_binding"]),
        ] {
            let checked = request(
                &json!({"command":"validate_cached_document", "path":path,
                "cache_dir":cache, "expected_binding":binding})
                .to_string(),
            )
            .unwrap();
            assert_eq!(checked["valid"], true);
        }
        assert_eq!(std::fs::read_to_string(&original).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        assert!(request(&initialize.to_string()).is_err());
        assert!(request(&preparation.to_string()).is_err());
    }

    #[test]
    fn cached_linked_copy_materializes_independent_sections_and_requires_original_binding() {
        verify_cached_linked_copy(false, false);
    }

    #[test]
    fn cached_managed_direct_copy_materializes_independent_sections_without_upstream_cache() {
        verify_cached_linked_copy(true, false);
    }

    #[test]
    fn cached_linked_copy_preserves_conditional_synchronization_without_flattening() {
        verify_cached_linked_copy(false, true);
    }

    fn verify_cached_linked_copy(managed: bool, conditional: bool) {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-linked-preparation-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Original.conf");
        let child = directory.join("Child.conf");
        let cache = directory.join("cache");
        let source = format!(
            "{}[Proxy]\r\n#!include Child.conf{}\r\n[Rule]\r\n#!include Child.conf\r\n",
            if managed {
                "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n"
            } else {
                ""
            },
            if conditional { " #!MACOS-ONLY" } else { "" }
        );
        let child_source = "[Proxy]\r\nOne = direct # retained\r\n[Rule]\r\nFINAL,One\r\n";
        std::fs::write(&path, &source).unwrap();
        std::fs::write(&child, child_source).unwrap();
        let checked = request(
            &json!({"command":"validate_cached_document", "path":path, "cache_dir":cache})
                .to_string(),
        )
        .unwrap();
        assert_eq!(checked["valid"], true);
        let input = json!({"command":"prepare_cached_linked_copy", "path":path, "cache_dir":cache,
            "sections":[{"name":"Proxy","arg":null}], "expected_binding":checked["binding"]});
        let prepared = request(&input.to_string()).unwrap();
        assert_eq!(prepared["binding"], checked["binding"]);
        let text = prepared["source"].as_str().unwrap();
        assert!(text.contains("[Proxy]\r\n#!include Original.conf\r\n"));
        assert!(text.contains("FINAL,One\r\n"));
        assert!(!text.contains("Child.conf"));
        assert!(!text.contains("#!MANAGED-CONFIG"));
        assert!(!text.contains("https://profiles.example.test/managed"));
        let mut independent = input.clone();
        independent["sections"] = json!([]);
        if conditional {
            assert!(request(&independent.to_string()).is_err());
        } else {
            let prepared = request(&independent.to_string()).unwrap();
            let text = prepared["source"].as_str().unwrap();
            assert!(text.contains("One = direct # retained\r\n"));
            assert!(text.contains("FINAL,One\r\n"));
            assert!(!text.contains("#!include"));
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        assert!(!cache.exists());
        let mut invalid = input.clone();
        invalid.as_object_mut().unwrap().remove("expected_binding");
        assert!(request(&invalid.to_string()).is_err());
        invalid = input.clone();
        invalid["sections"] = json!([{"name":"Missing","arg":null}]);
        assert!(request(&invalid.to_string()).is_err());
        std::fs::write(&child, format!("{child_source}# changed\n")).unwrap();
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn cached_document_validation_requests_guard_bindings_and_keep_failures_private() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-cached-validation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("Profile.conf");
        let cache = directory.join("cache");
        std::fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let mut input =
            json!({"command":"validate_cached_document", "path":path, "cache_dir":cache});
        let checked = request(&input.to_string()).unwrap();
        assert_eq!(checked["valid"], true);
        assert_eq!(checked["summary"]["rule_declarations"], 1);
        assert_eq!(checked["summary"]["proxies"], 0);
        input["expected_binding"] = checked["binding"].clone();
        request(&input.to_string()).unwrap();
        std::fs::write(&path, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(request(&input.to_string()).is_err());
        input["expected_binding"] = serde_json::Value::Null;
        std::fs::write(&path, "[Proxy]\n#!include https://config.example.test/source?token=mock-secret\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let error = request(&input.to_string()).unwrap_err().to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("https://"));
        assert!(!cache.exists());
    }

    #[test]
    fn managed_upstream_copy_requests_derive_reference_and_protect_edit_target() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
        let input = json!({"command":"linked_managed_document_copy", "source":source,
            "sections":[{"name":"Rule","arg":null}],
            "editable_sections":[{"name":"Proxy","arg":null}]});
        let copy = request(&input.to_string()).unwrap();
        let text = copy["source"].as_str().unwrap();
        assert!(
            text.contains(
                "[Rule]\n#!include https://config.example.test/profile?token=mock-secret\n"
            )
        );
        assert!(text.contains("[Proxy]\nOne = direct\n"));
        assert!(!text.contains("MANAGED-CONFIG"));
        let mut invalid = input.clone();
        invalid["editable_sections"] = input["sections"].clone();
        assert!(request(&invalid.to_string()).is_err());
        invalid = input;
        invalid["source"] = "#!MANAGED-CONFIG https://[invalid?token=mock-secret\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n".into();
        let error = request(&invalid.to_string()).unwrap_err().to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("https://"));
    }

    #[test]
    fn linked_copy_selects_section_references_without_loading_sources() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n";
        let sections =
            request(&json!({"command":"linked_document_sections", "source":source}).to_string())
                .unwrap();
        assert_eq!(sections["sections"].as_array().unwrap().len(), 3);
        let copy = request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Proxy", "arg":null}]}).to_string()).unwrap();
        let text = copy["source"].as_str().unwrap();
        assert!(text.contains("[Proxy]\r\n#!include Original.conf\r\n"));
        assert!(text.contains("FINAL,One"));
        assert!(!text.contains("mock-secret"));
        assert!(request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Proxy", "arg":null, "extra":true}]}).to_string()).is_err());
    }

    #[test]
    fn document_creation_and_local_copy_preserve_unrelated_source() {
        let created = request(r#"{"command":"new_document"}"#).unwrap();
        let source = created["source"].as_str().unwrap();
        validate_profile_source_edit("", source).unwrap();
        assert!(source.contains("FINAL,DIRECT"));
        let source = "#!name=Example\r\n#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n#!managed-config https://config.example.test/other\r\n# #!MANAGED-CONFIG keep comment\r\n[Proxy]\r\n#!include detached.dconf\r\n[Proxy Group]\r\nGroup = select,DIRECT #!MACOS-ONLY\r\n[Rule]\r\nFINAL,Group";
        let copy =
            request(&json!({ "command": "local_document_copy", "source": source }).to_string())
                .unwrap();
        let copy = copy["source"].as_str().unwrap();
        let expected = source
            .replace(
                "#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n",
                "",
            )
            .replace("#!managed-config https://config.example.test/other\r\n", "");
        assert_eq!(copy, expected);
        assert_eq!(
            request(&json!({ "command": "document_info", "source": copy }).to_string()).unwrap()["managed"],
            false
        );
        assert_eq!(local_profile_copy(copy).unwrap(), copy);
    }

    #[test]
    fn document_edit_validation_rejects_new_errors_and_preserves_existing_external_references() {
        let original = "[Proxy Group]\nGroup = select,DIRECT\n[Rule]\nFINAL,Group\n";
        for source in [
            original.replace("FINAL,Group", "FINAL,Missing"),
            original.replace("select,DIRECT", "select,Missing"),
            "[Proxy]\nBroken = http, proxy.example.test\n".into(),
        ] {
            assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": source }).to_string()).is_err());
        }
        let external = "[Proxy]\n#!include missing.example.test\n[Rule]\nFINAL,External\n";
        let result = request(&json!({ "command": "validate_document_edit", "original": external, "source": format!("{external}# keep\n") }).to_string()).unwrap();
        assert_eq!(result, json!({ "valid": true }));
        let source = original.replace("select,DIRECT", "select,DIRECT,REJECT");
        assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": source }).to_string()).is_ok());
    }

    #[test]
    fn document_info_identifies_managed_metadata_without_loading_resources() {
        for source in [
            "#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\nFINAL,DIRECT\n",
            "#!managed-config https://config.example.test/profile\n[Proxy]\n#!include missing.example.test\n",
        ] {
            let result =
                request(&json!({ "command": "document_info", "source": source }).to_string())
                    .unwrap();
            assert_eq!(result["managed"], true);
            assert!(!result.to_string().contains("config.example.test"));
        }
        let result = request(&json!({ "command": "document_info", "source": "# note: #!MANAGED-CONFIG\n[Rule]\nFINAL,DIRECT\n" }).to_string()).unwrap();
        assert_eq!(result["managed"], false);
        let result = request(&json!({ "command": "document_info", "source": "[Proxy]\n#!include Nodes.dconf, Other.dconf\nLocal = direct\n[General]\n# note\nipv6 = false\n" }).to_string()).unwrap();
        assert_eq!(
            result["sections"][0]["includes"],
            json!(["Nodes.dconf", "Other.dconf"])
        );
        assert_eq!(result["sections"][0]["local_declarations"], 1);
        assert_eq!(result["sections"][1]["includes"], json!([]));
        assert_eq!(result["sections"][1]["local_declarations"], 1);
    }

    #[test]
    fn malformed_document_metadata_and_repair_do_not_expose_source() {
        let original = "[Rule\r\n#!MANAGED-CONFIG https://config.example.test/profile\r\n";
        let result =
            request(&json!({ "command": "document_info", "source": original }).to_string())
                .unwrap();
        assert_eq!(
            result,
            json!({ "managed": true, "sections": [], "syntax_valid": false, "syntax_error_line": 1 })
        );
        assert!(!result.to_string().contains("config.example.test"));
        let repaired = "[Rule]\r\nFINAL,DIRECT\r\n";
        assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": repaired }).to_string()).is_err());
        let original = "[Rule\r\nFINAL,DIRECT\r\n";
        assert_eq!(request(&json!({ "command": "validate_document_edit", "original": original, "source": repaired }).to_string()).unwrap(), json!({ "valid": true }));
        let info = request(&json!({ "command": "document_info", "source": repaired }).to_string())
            .unwrap();
        assert_eq!(info["syntax_valid"], true);
        assert!(info["syntax_error_line"].is_null());
    }

    #[test]
    fn policy_rename_preview_includes_ponte_references() {
        let source = "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old\nserver-proxy-name = Old, DIRECT\n";
        let input = json!({ "command": "preview_policy_rename", "source": source, "line": 2,
            "expected_raw_line": "Old = direct\n", "name": "New" });
        let preview = request(&input.to_string()).unwrap();
        assert_eq!(preview["references_changed"], 2);
        assert!(
            preview["source"]
                .as_str()
                .unwrap()
                .contains("client-proxy-name = New\nserver-proxy-name = New, DIRECT\n")
        );
    }

    #[test]
    fn policy_rename_preview_and_external_acknowledgement_are_separate() {
        let source = "[Proxy]\nOld = direct\n[Rule]\n#!include missing.example.test\nFINAL,Old\n";
        let mut input = json!({ "command": "preview_policy_rename", "source": source, "line": 2,
            "expected_raw_line": "Old = direct\n", "name": "New" });
        let preview = request(&input.to_string()).unwrap();
        assert_eq!(preview["external_references"], true);
        assert_eq!(preview["declarations_changed"], 1);
        input["command"] = json!("rename_policy");
        assert!(request(&input.to_string()).is_err());
        input["allow_external_references"] = json!(true);
        assert_eq!(request(&input.to_string()).unwrap(), preview);
        input["expected_raw_line"] = json!("changed");
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn group_mutation_requests_add_duplicate_delete_and_reject_references() {
        let definition = request(r#"{"command":"parse_group","body":"select,DIRECT"}"#).unwrap();
        let added = request(
            &json!({ "command": "add_group_entry", "source": "",
            "name": "Example", "definition": definition })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "group_entries", "source": added["source"] }).to_string())
                .unwrap();
        let row = &rows["entries"][0];
        let copied = request(
            &json!({ "command": "duplicate_group_entry", "source": added["source"],
            "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
            "definition": row["definition"] })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "group_entries", "source": copied["source"] }).to_string())
                .unwrap();
        let copy = &rows["entries"][1];
        let delete = json!({ "command": "delete_group_entry", "source": copied["source"],
            "line": copy["line"], "expected_raw_line": copy["raw_line"] });
        let deleted = request(&delete.to_string()).unwrap();
        assert_eq!(deleted["source"], added["source"]);
        let mut referenced = delete;
        referenced["source"] = json!(format!(
            "{}[Rule]\nFINAL,Copy\n",
            copied["source"].as_str().unwrap()
        ));
        assert!(request(&referenced.to_string()).is_err());
    }

    #[test]
    fn group_network_condition_requests_preserve_order_and_validate_edits() {
        let definition = parse_group_definition(
            "SsId,default=DIRECT,SSID:Example=DIRECT,hidden=true,SSID:Example=REJECT",
        )
        .unwrap();
        let state = request(
            &json!({"command":"group_network_conditions","definition":definition}).to_string(),
        )
        .unwrap();
        assert_eq!(state["supported"], true);
        assert_eq!(state["parameter_indices"], json!([1, 3]));
        assert_eq!(
            state["conditions"],
            json!([["SSID:Example", "DIRECT"], ["SSID:Example", "REJECT"]])
        );
        let conditions = json!([
            ["SSID:Example", "REJECT"],
            ["SSID:Example", "DIRECT"],
            ["TYPE:WIRED", "DIRECT"]
        ]);
        let updated = request(&json!({"command":"replace_group_network_conditions","definition":definition,"conditions":conditions}).to_string()).unwrap();
        assert_eq!(updated["group_type"], "SsId");
        let reread = request(
            &json!({"command":"group_network_conditions","definition":updated}).to_string(),
        )
        .unwrap();
        assert_eq!(reread["conditions"], conditions);
        assert!(request(&json!({"command":"replace_group_network_conditions","definition":definition,"conditions":[["TYPE:invalid","DIRECT"]]}).to_string()).is_err());
        assert_eq!(definition.parameters.len(), 4);
    }

    #[test]
    fn group_member_selection_checks_draft_sources_without_changing_runtime_validation() {
        for (body, ready) in [
            ("select", false),
            ("url-test", false),
            ("fallback", false),
            ("load-balance", false),
            ("smart", false),
            ("subnet", true),
            ("select,DIRECT", true),
            ("select,include-all-proxies=false", false),
            ("select,include-all-proxies=true", true),
            ("select,INCLUDE-ALL-PROXIES=YES", true),
            ("select,policy-path=", false),
            ("select,policy-path=https://example.test/list", true),
            ("select,include-other-group=", false),
            ("select,include-other-group=Example", true),
            (
                "select,include-all-proxies=true,include-all-proxies=false",
                false,
            ),
        ] {
            let definition = parse_group_definition(body).unwrap();
            let result = request(
                &json!({"command": "group_member_selection", "definition": definition}).to_string(),
            )
            .unwrap();
            assert_eq!(result["can_continue"], ready, "{body}");
            assert_eq!(
                parse_group_definition(&serialize_group_definition(&definition).unwrap()).unwrap(),
                definition
            );
        }
        assert!(request(r#"{"command":"group_member_selection","definition":{"group_type":"unknown","members":[],"parameters":[]}}"#).is_err());
    }

    #[test]
    fn group_schema_primary_fields_do_not_restrict_parameter_round_trips() {
        let schema = request(r#"{"command":"group_schema"}"#).unwrap();
        for entry in schema["types"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let primary = entry["primary_parameters"].as_array().unwrap();
            assert!(!primary.is_empty(), "{name}");
            for key in primary {
                assert!(
                    schema["common_parameters"]
                        .as_array()
                        .unwrap()
                        .contains(key)
                        || entry["parameters"].as_array().unwrap().contains(key),
                    "{name}: {key}"
                );
            }
            assert_eq!(
                primary.len(),
                primary
                    .iter()
                    .map(|key| key.as_str().unwrap())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            );
            let body = format!(
                "{name},DIRECT,url=https://probe.example.test/,interval=60,category=Example,extension=synthetic,interval=120"
            );
            let parsed =
                request(&json!({"command":"parse_group","body":body}).to_string()).unwrap();
            let serialized =
                request(&json!({"command":"serialize_group","definition":parsed}).to_string())
                    .unwrap();
            let reparsed =
                request(&json!({"command":"parse_group","body":serialized["body"]}).to_string())
                    .unwrap();
            assert_eq!(reparsed, parsed, "{name}");
        }
        let primary = |name: &str| {
            schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap()["primary_parameters"]
                .clone()
        };
        assert_eq!(primary("select"), json!(["hidden", "underlying-proxy"]));
        assert_eq!(primary("subnet"), json!(["hidden", "default"]));
        assert_eq!(primary("url"), primary("url-test"));
        assert_eq!(primary("ssid"), primary("subnet"));
        for name in ["select", "load-balance", "smart", "subnet"] {
            assert!(
                !primary(name)
                    .as_array()
                    .unwrap()
                    .contains(&json!("no-alert"))
            );
        }
        assert!(
            !primary("smart")
                .as_array()
                .unwrap()
                .contains(&json!("interval"))
        );
    }

    #[test]
    fn group_schema_editor_fields_follow_group_type_without_restricting_serialization() {
        let schema = request(r#"{"command":"group_schema"}"#).unwrap();
        for entry in schema["types"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let parameters = entry["editor_parameters"].as_array().unwrap();
            if matches!(name, "subnet" | "ssid") {
                assert_eq!(
                    entry["editor_parameters"],
                    json!(["default", "cellular", "hidden", "icon-url"])
                );
            } else {
                let expected = entry["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .chain(schema["common_parameters"].as_array().unwrap())
                    .cloned()
                    .collect::<Vec<_>>();
                assert_eq!(parameters, &expected, "{name}");
            }
            for key in entry["primary_parameters"].as_array().unwrap() {
                assert!(parameters.contains(key), "{name}: {key}");
            }
        }
        for name in ["subnet", "ssid"] {
            let definition = parse_group_definition(&format!(
                "{name},default=DIRECT,SSID:Office-*=REJECT,TYPE:WIRED=DIRECT,SSID:Office-*=DIRECT,policy-path=legacy.example.test"
            )).unwrap();
            let serialized =
                request(&json!({"command":"serialize_group","definition":definition}).to_string())
                    .unwrap();
            let reparsed =
                request(&json!({"command":"parse_group","body":serialized["body"]}).to_string())
                    .unwrap();
            assert_eq!(reparsed, serde_json::to_value(definition).unwrap());
        }
    }

    #[test]
    fn group_requests_expose_schema_and_preserve_source_annotations() {
        let schema = request(r#"{"command":"group_schema"}"#).unwrap();
        assert_eq!(schema["types"].as_array().unwrap().len(), GROUP_TYPES.len());
        assert_eq!(
            schema["parameter_defaults"]["update-interval"],
            DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS.to_string()
        );
        assert_eq!(
            schema["creation_types"],
            json!([
                "select",
                "url-test",
                "fallback",
                "load-balance",
                "subnet",
                "smart"
            ])
        );
        for alias in ["ssid", "url"] {
            assert!(
                schema["types"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["name"] == alias)
            );
            let parsed = request(
                &json!({ "command": "parse_group", "body": format!("{alias},DIRECT") }).to_string(),
            )
            .unwrap();
            assert_eq!(parsed["group_type"], alias);
            let rendered =
                request(&json!({ "command": "serialize_group", "definition": parsed }).to_string())
                    .unwrap();
            assert!(rendered["body"].as_str().unwrap().starts_with(alias));
        }
        let source = "[Proxy Group]\nGroup = select, DIRECT # keep\n";
        let rows =
            request(&json!({ "command": "group_entries", "source": source }).to_string()).unwrap();
        let row = &rows["entries"][0];
        let mut definition = row["definition"].clone();
        definition["members"] = json!(["DIRECT", "REJECT"]);
        let rendered =
            request(&json!({ "command": "serialize_group", "definition": definition }).to_string())
                .unwrap();
        let parsed =
            request(&json!({ "command": "parse_group", "body": rendered["body"] }).to_string())
                .unwrap();
        assert_eq!(parsed, definition);
        let updated = request(
            &json!({ "command": "update_group_entry", "source": source,
            "line": row["line"], "expected_raw_line": row["raw_line"], "definition": definition })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            updated["source"],
            source.replace("select, DIRECT", "select, DIRECT, REJECT")
        );
    }

    #[test]
    fn imports_share_links_and_reports_links_the_runtime_refuses() {
        let text = "vless://00000000-0000-4000-8000-000000000001@proxy.example.test:443?security=tls&type=httpupgrade&path=%2Fup#Mock\n\
            vless://not-a-valid-id-because-it-is-much-too-long@192.0.2.1:443#Bad\n\
            hysteria2://mock-pass@192.0.2.1:443\n";
        let response =
            request(&json!({"command":"import_share_links","text":text}).to_string()).unwrap();
        let imports = response["imports"].as_array().unwrap();
        assert_eq!(imports.len(), 3);
        assert_eq!(imports[0]["line"], 1);
        assert_eq!(imports[0]["proxy"]["name"], "Mock");
        assert_eq!(
            imports[0]["proxy"]["definition"],
            "vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, ws=true, ws-path=/up, ws-http-upgrade=true, tls=true"
        );
        assert!(imports[0].get("error").is_none());
        assert!(imports[1]["error"].as_str().unwrap().contains("user id"));
        assert!(imports[1].get("proxy").is_none());
        assert!(
            imports[2]["error"]
                .as_str()
                .unwrap()
                .contains("not supported")
        );
        assert!(request(r#"{"command":"import_share_links"}"#).is_err());
    }

    #[test]
    fn exposes_schema_and_round_trips_ordered_parameters_without_runtime() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let types = schema["types"].as_array().unwrap();
        assert_eq!(types.len(), PROXY_TYPES.len());
        let vmess = types.iter().find(|entry| entry["name"] == "vmess").unwrap();
        assert_eq!(
            vmess["parameter_choices"]["encrypt-method"],
            json!(["aes-128-gcm", "chacha20-ietf-poly1305"])
        );
        let ss = types.iter().find(|entry| entry["name"] == "ss").unwrap();
        let ss_choices = ss["parameter_choices"]["encrypt-method"]
            .as_array()
            .unwrap();
        assert!(!ss_choices.contains(&json!("auto")));
        assert!(ss_choices.contains(&json!("none")));
        assert!(
            schema["parameter_choices"]["encrypt-method"]
                .as_array()
                .unwrap()
                .contains(&json!("auto"))
        );
        assert!(
            types
                .iter()
                .any(|entry| entry["name"] == "wireguard" && entry["layout"] == "params_only")
        );
        let definition = request(
            &json!({
                "command": "parse_proxy",
                "body": "external, exec=/opt/mock, local-port=8080, args=one, args=two",
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(definition["parameters"].as_array().unwrap().len(), 4);
        let rendered =
            request(&json!({ "command": "serialize_proxy", "definition": definition }).to_string())
                .unwrap();
        assert_eq!(
            rendered["body"],
            "external, exec=/opt/mock, local-port=8080, args=one, args=two"
        );
    }

    #[test]
    fn rejects_unknown_requests_and_oversized_input() {
        assert!(request(r#"{"command":"proxy_schema","unknown":true}"#).is_err());
        assert!(request(r#"{"command":"run"}"#).is_err());
        assert!(request(&" ".repeat(1024 * 1024 + 1)).is_err());
    }

    #[test]
    fn snell_ech_editor_roundtrips_new_options_without_materializing_credentials() {
        let config = include_str!("../../../testdata/mock-snell-ech-config.txt").trim();
        let body = format!(
            "snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={config}, reuse=true"
        );
        let definition =
            request(&json!({"command":"parse_proxy","body":body}).to_string()).unwrap();
        let presentation = request(
            &json!({"command":"proxy_editor_presentation","definition":definition}).to_string(),
        )
        .unwrap();
        assert!(
            presentation["editor_parameters"]
                .as_array()
                .unwrap()
                .contains(&json!("ech-config"))
        );
        assert!(
            !presentation["editor_parameters"]
                .as_array()
                .unwrap()
                .contains(&json!("obfs-uri"))
        );
        assert!(!presentation.to_string().contains("mock-secret"));
        let rendered =
            request(&json!({"command":"serialize_proxy","definition":definition}).to_string())
                .unwrap();
        let reparsed =
            request(&json!({"command":"parse_proxy","body":rendered["body"]}).to_string()).unwrap();
        assert_eq!(reparsed, definition);
    }

    #[test]
    fn proxy_editor_presentation_accepts_partial_drafts_without_echoing_credentials() {
        let presentation = request(
            &json!({"command":"proxy_editor_presentation", "definition":{
                "protocol":"snell", "server":null, "port":null, "positional":[],
                "parameters":[["version","6"],["psk","mock-secret"],["obfs","tls"]],
            }})
            .to_string(),
        )
        .unwrap();
        let fields = presentation["editor_parameters"].as_array().unwrap();
        assert!(fields.contains(&json!("mode")));
        assert!(!fields.contains(&json!("obfs")));
        assert_eq!(presentation["parameter_choices"]["obfs"], json!([]));
        assert_eq!(
            presentation["parameter_choices"]["mode"],
            json!(["default", "unshaped", "unsafe-raw"])
        );
        assert_eq!(
            presentation["refresh_parameters"],
            json!(["version", "obfs"])
        );
        assert!(!presentation.to_string().contains("mock-secret"));
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let snell = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "snell")
            .unwrap();
        assert!(
            !snell["editor_parameters"]
                .as_array()
                .unwrap()
                .contains(&json!("mode"))
        );
        assert_eq!(snell["refresh_parameters"], json!(["version", "obfs"]));
    }

    #[test]
    fn proxy_editor_ip_version_default_matches_schema_and_draft_presentation() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        for metadata in schema["types"].as_array().unwrap() {
            let protocol = metadata["name"].as_str().unwrap();
            let has_field = metadata["editor_parameters"]
                .as_array()
                .is_some_and(|fields| fields.contains(&json!("ip-version")));
            let expected = if has_field {
                json!("dual")
            } else {
                Value::Null
            };
            assert_eq!(metadata["default_values"]["ip-version"], expected);
            for parameters in [
                json!([]),
                json!([["IP-VERSION", ""]]),
                json!([["ip-version", "prefer-v6"]]),
            ] {
                let presentation = request(
                    &json!({"command":"proxy_editor_presentation", "definition":{
                        "protocol":protocol.to_ascii_uppercase(), "server":null, "port":null,
                        "positional":[], "parameters":parameters,
                    }})
                    .to_string(),
                )
                .unwrap();
                assert_eq!(presentation["default_values"]["ip-version"], expected);
            }
        }
    }

    #[test]
    fn proxy_editor_optional_credentials_match_schema_and_presentation() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        for protocol in [
            "http",
            "https",
            "h2-connect",
            "masque",
            "socks5",
            "socks5-tls",
            "ss",
            "ssh",
            "trojan",
        ] {
            let metadata = schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == protocol)
                .unwrap();
            let presentation = request(&json!({"command":"proxy_editor_presentation", "definition":{
                "protocol":protocol.to_ascii_uppercase(), "server":null, "port":null,
                "positional":["mock-user", "mock-pass"], "parameters":[["password", "mock-secret"]],
            }}).to_string()).unwrap();
            assert_eq!(
                metadata["optional_credentials"],
                presentation["optional_credentials"]
            );
            if protocol == "ssh" {
                assert_eq!(presentation["optional_credentials"], json!(["password"]));
                assert_eq!(metadata["required_parameters"], json!(["username"]));
            }
            assert!(!presentation.to_string().contains("mock-secret"));
            assert!(!presentation.to_string().contains("mock-pass"));
            assert!(!presentation.to_string().contains("mock-user"));
        }
    }

    #[test]
    fn proxy_editor_ssh_schema_exposes_idle_timeout_default() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let ssh = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "ssh")
            .unwrap();
        assert_eq!(ssh["default_values"]["idle-timeout"], "180");
        let presentation = request(
            &json!({"command":"proxy_editor_presentation", "definition":{
                "protocol":"SSH", "server":null, "port":null, "positional":[],
                "parameters":[["idle-timeout", "30"], ["custom", "mock-value"]],
            }})
            .to_string(),
        )
        .unwrap();
        assert_eq!(presentation["default_values"]["idle-timeout"], "180");
    }

    #[test]
    fn proxy_editor_tuic_schema_exposes_auth_fields_and_display_defaults() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        for name in ["tuic", "tuic-v5"] {
            let entry = schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap();
            let fields = entry["editor_parameters"].as_array().unwrap();
            assert_eq!(fields.contains(&json!("token")), name == "tuic");
            assert_eq!(fields.contains(&json!("uuid")), name == "tuic-v5");
            assert_eq!(fields.contains(&json!("password")), name == "tuic-v5");
            assert!(!fields.contains(&json!("username")));
            assert_eq!(
                entry["default_values"],
                json!({"alpn":"h3", "ip-version":"dual", "port-hopping-interval":"30"})
            );
            assert_eq!(entry["advanced_editor_parameters"], json!([]));
        }
    }

    #[test]
    fn proxy_editor_named_tunnel_effective_reference_preserves_empty_and_case_precedence() {
        for protocol in ["WIREGUARD", "TailScale"] {
            for (upper, expected) in [("mock-upper", json!("mock-upper")), ("", json!(null))] {
                let presentation = request(
                    &json!({"command":"proxy_editor_presentation", "definition":{
                        "protocol":protocol, "server":null, "port":null, "positional":[],
                        "parameters":[["SECTION-NAME",upper],["section-name","mock-lower"],
                                      ["password","mock-secret"]]
                    }})
                    .to_string(),
                )
                .unwrap();
                assert_eq!(presentation["effective_section_name"], expected);
                assert!(!presentation.to_string().contains("mock-secret"));
            }
        }
    }

    #[test]
    fn proxy_editor_masque_schema_exposes_tls_and_advanced_hopping_without_shadow_tls() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "masque")
            .unwrap();
        let fields = entry["editor_parameters"].as_array().unwrap();
        for key in ["username", "password", "sni", "client-cert"] {
            assert!(fields.contains(&json!(key)));
        }
        for key in ["udp-relay", "tls", "port-hopping", "shadow-tls-password"] {
            assert!(!fields.contains(&json!(key)));
        }
        assert_eq!(
            entry["advanced_editor_parameters"],
            json!(["port-hopping", "port-hopping-interval"])
        );
        assert_eq!(
            entry["default_values"],
            json!({"ip-version":"dual", "port-hopping-interval":"30"})
        );
    }

    #[test]
    fn proxy_editor_named_tunnel_schemas_scope_section_reference_and_transport_fields() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        for name in ["wireguard", "tailscale"] {
            let entry = schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap();
            assert_eq!(entry["layout"], "params_only");
            let fields = entry["editor_parameters"].as_array().unwrap();
            for key in ["section-name", "underlying-proxy", "ecn", "test-url"] {
                assert!(fields.contains(&json!(key)));
            }
            assert_eq!(fields.contains(&json!("interface")), name == "tailscale");
            for key in ["username", "password", "client-cert", "shadow-tls-password"] {
                assert!(!fields.contains(&json!(key)));
            }
            assert_eq!(entry["advanced_editor_parameters"], json!([]));
            assert_eq!(entry["repeatable_parameters"], json!([]));
        }
    }

    #[test]
    fn proxy_editor_external_schema_exposes_repeatable_fields_without_credentials() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "external")
            .unwrap();
        assert_eq!(entry["layout"], "params_only");
        assert_eq!(entry["repeatable_parameters"], json!(["args", "addresses"]));
        let fields = entry["editor_parameters"].as_array().unwrap();
        assert!(fields.contains(&json!("udp-relay")));
        assert!(!fields.contains(&json!("password")));
        assert!(!fields.contains(&json!("client-cert")));
        for other in schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["name"] != "external")
        {
            assert_eq!(other["repeatable_parameters"], json!([]));
        }
    }

    #[test]
    fn proxy_editor_builtin_alias_schemas_scope_egress_and_testing() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        for name in [
            "direct",
            "reject",
            "reject-drop",
            "reject-no-drop",
            "reject-tinygif",
        ] {
            let entry = schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap();
            assert_eq!(entry["layout"], "type_only");
            let fields = entry["editor_parameters"].as_array().unwrap();
            for key in ["interface", "test-url", "block-quic"] {
                assert!(fields.contains(&json!(key)));
            }
            for key in [
                "username",
                "password",
                "client-cert",
                "shadow-tls-password",
                "underlying-proxy",
                "ecn",
                "no-error-alert",
                "hybrid",
            ] {
                assert!(!fields.contains(&json!(key)));
            }
            assert_eq!(entry["advanced_editor_parameters"], json!([]));
            assert_eq!(entry["default_values"], json!({"ip-version":"dual"}));
        }
    }

    #[test]
    fn proxy_editor_trust_tunnel_schema_scopes_h3_extension_and_stream_default() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "trust-tunnel")
            .unwrap();
        let fields = entry["editor_parameters"].as_array().unwrap();
        for key in [
            "username",
            "password",
            "headers",
            "max-streams",
            "client-cert",
        ] {
            assert!(fields.contains(&json!(key)));
        }
        assert!(!fields.contains(&json!("h3")));
        assert!(!fields.contains(&json!("udp-relay")));
        assert!(
            entry["advanced_editor_parameters"]
                .as_array()
                .unwrap()
                .contains(&json!("h3"))
        );
        assert_eq!(
            entry["default_values"],
            json!({"ip-version":"dual", "max-streams":"3"})
        );
    }

    #[test]
    fn proxy_editor_h2_connect_schema_scopes_udp_extension_and_stream_default() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "h2-connect")
            .unwrap();
        let fields = entry["editor_parameters"].as_array().unwrap();
        for key in [
            "username",
            "password",
            "headers",
            "max-streams",
            "client-cert",
        ] {
            assert!(fields.contains(&json!(key)));
        }
        assert!(!fields.contains(&json!("udp-relay")));
        assert!(
            entry["advanced_editor_parameters"]
                .as_array()
                .unwrap()
                .contains(&json!("udp-relay"))
        );
        assert_eq!(
            entry["default_values"],
            json!({"ip-version":"dual", "max-streams":"3"})
        );
    }

    #[test]
    fn proxy_editor_hysteria2_schema_scopes_main_and_advanced_bandwidth_fields() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "hysteria2")
            .unwrap();
        let fields = entry["editor_parameters"].as_array().unwrap();
        assert!(fields.contains(&json!("password")));
        assert!(fields.contains(&json!("download-bandwidth")));
        assert!(fields.contains(&json!("salamander-password")));
        assert!(fields.contains(&json!("gecko-password")));
        assert!(!fields.contains(&json!("username")));
        assert!(!fields.contains(&json!("upload-bandwidth")));
        assert_eq!(
            entry["advanced_editor_parameters"],
            json!(["upload-bandwidth"])
        );
        assert_eq!(
            entry["default_values"],
            json!({"alpn":"h3", "ip-version":"dual", "port-hopping-interval":"30"})
        );
    }

    #[test]
    fn source_requests_preserve_annotation_and_enforce_the_raw_line_precondition() {
        let source = "[Proxy]\nExample = http, proxy.example.test, 8080 # note\n";
        let rows =
            request(&json!({ "command": "proxy_entries", "source": source }).to_string()).unwrap();
        let entry = &rows["entries"][0];
        let mut definition = entry["definition"].clone();
        definition["port"] = json!(8888);
        let mut update = json!({
            "command": "update_proxy_entry", "source": source,
            "line": entry["line"], "expected_raw_line": entry["raw_line"], "definition": definition,
        });
        let changed = request(&update.to_string()).unwrap();
        assert_eq!(changed["source"], source.replace("8080", "8888"));
        update["expected_raw_line"] = json!("changed");
        assert!(request(&update.to_string()).is_err());
    }

    #[test]
    fn source_mutation_requests_add_duplicate_and_delete() {
        let definition = request(r#"{"command":"parse_proxy","body":"direct"}"#).unwrap();
        let added = request(
            &json!({ "command": "add_proxy_entry", "source": "",
            "name": "Example", "definition": definition })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "proxy_entries", "source": added["source"] }).to_string())
                .unwrap();
        let row = &rows["entries"][0];
        let copied = request(
            &json!({ "command": "duplicate_proxy_entry", "source": added["source"],
            "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
            "definition": row["definition"] })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "proxy_entries", "source": copied["source"] }).to_string())
                .unwrap();
        let copy = &rows["entries"][1];
        let deleted = request(
            &json!({ "command": "delete_proxy_entry", "source": copied["source"],
            "line": copy["line"], "expected_raw_line": copy["raw_line"] })
            .to_string(),
        )
        .unwrap();
        assert_eq!(deleted["source"], added["source"]);
    }

    #[test]
    fn tailscale_identity_maintenance_requests_leave_empty_storage_untouched() {
        let directory = std::env::temp_dir().join(format!(
            "spike-ffi-identities-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let old = directory.join("Old.conf");
        let new = directory.join("New.conf");
        let state = directory.join("state");
        let cache = directory.join("cache");
        std::fs::write(
            &new,
            "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
        )
        .unwrap();
        let inspected = request(
            &json!({"command":"inspect_unused_tailscale_identities", "state_dir":state,
                "cache_dir":cache, "profiles":[new]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            (
                inspected["identities"].as_u64(),
                inspected["records"].as_u64()
            ),
            (Some(0), Some(0))
        );
        let reclaimed = request(
            &json!({"command":"reclaim_unused_tailscale_identities", "state_dir":state,
                "cache_dir":cache, "profiles":[new], "plan":inspected["plan"]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(reclaimed, inspected);
        for (command, keys) in [
            ("link_renamed_tailscale_identities", ["from", "to"]),
            ("unlink_renamed_tailscale_identities", ["dropped", "kept"]),
        ] {
            let mut input = json!({"command":command, "state_dir":state, "cache_dir":cache});
            input[keys[0]] = json!(old);
            input[keys[1]] = json!(new);
            assert_eq!(request(&input.to_string()).unwrap()["count"], 0);
            input["unexpected"] = true.into();
            assert!(request(&input.to_string()).is_err());
        }
        assert!(!state.exists() && !cache.exists());
    }
}
