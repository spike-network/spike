//! Offline profile editing: the JSON request surface that native editors use
//! to read, plan and save profile files without a running engine.

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;
mod cached_dispatch;
mod graph_copy;
mod managed_graph;
mod named_tunnel_copy;
mod section_dispatch;
mod section_graph;
use spike_core::profile::{
    COMMON_GROUP_PARAMS, GeneralEntryValueChange, GeneralValueChange, GroupDefinition,
    ProxyDefinition,
};

#[cfg(test)]
pub(crate) static NEXT_TEST_ROOT_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(super) struct StoreLabels {
    pub(super) unavailable: &'static str,
    pub(super) full: &'static str,
    pub(super) exhausted: &'static str,
    pub(super) missing: &'static str,
}

struct StoreState<T> {
    next: u64,
    entries: std::collections::BTreeMap<u64, T>,
}

pub(super) struct PreparationStore<T> {
    labels: StoreLabels,
    inner: std::sync::Mutex<StoreState<T>>,
}

impl<T> PreparationStore<T> {
    pub(super) const fn new(labels: StoreLabels) -> Self {
        Self {
            labels,
            inner: std::sync::Mutex::new(StoreState {
                next: 0,
                entries: std::collections::BTreeMap::new(),
            }),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, StoreState<T>>> {
        self.inner
            .lock()
            .map_err(|_| anyhow!(self.labels.unavailable))
    }

    pub(super) fn insert<R>(&self, make: impl FnOnce(u64) -> (T, R)) -> Result<R> {
        let mut store = self.lock()?;
        ensure!(store.entries.len() < 8, "{}", self.labels.full);
        let id = store
            .next
            .checked_add(1)
            .ok_or_else(|| anyhow!(self.labels.exhausted))?;
        let (entry, result) = make(id);
        store.next = id;
        store.entries.insert(id, entry);
        Ok(result)
    }

    pub(super) fn get(&self, id: u64) -> Result<T>
    where
        T: Clone,
    {
        self.lock()?
            .entries
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!(self.labels.missing))
    }

    pub(super) fn get_mapped<R>(
        &self,
        id: u64,
        extract: impl FnOnce(&T) -> Option<R>,
        missing: &'static str,
    ) -> Result<R> {
        self.lock()?
            .entries
            .get(&id)
            .and_then(extract)
            .ok_or_else(|| anyhow!(missing))
    }

    pub(super) fn replace_if<R>(
        &self,
        id: u64,
        guard: impl FnOnce(&T) -> bool,
        make: impl FnOnce() -> (T, R),
        error: &'static str,
    ) -> Result<R> {
        let mut store = self.lock()?;
        ensure!(store.entries.get(&id).is_some_and(guard), "{error}");
        let (entry, result) = make();
        store.entries.insert(id, entry);
        Ok(result)
    }

    pub(super) fn remove(&self, id: u64) -> Result<Value> {
        self.lock()?.entries.remove(&id);
        Ok(serde_json::json!({"released": true}))
    }
}

pub(super) fn creations_json(
    documents: &[spike_core::profile::PlannedLinkedSectionDocument],
) -> Vec<Value> {
    documents
        .iter()
        .map(|document| serde_json::json!({"path": document.path, "source": document.source}))
        .collect()
}

pub(super) fn str_err<T, E: std::fmt::Display + std::fmt::Debug + Send + Sync + 'static>(
    result: std::result::Result<T, E>,
) -> Result<T> {
    result.map_err(anyhow::Error::msg)
}

pub fn named_tunnel_copy_sources(
    id: u64,
) -> Result<std::sync::Arc<crate::unlink::transaction::CachedNamedTunnelCopyGraphSources>> {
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

macro_rules! define_requests {
    (@step [$($done:tt)*] []) => {
        #[derive(Deserialize)]
        #[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
        enum Request {
            $($done)*
        }
    };
    (@step [$($done:tt)*] [@group () { $( $(#[$m:meta])* $v:ident { $($f:tt)* } ),* $(,)? } $($rest:tt)*]) => {
        define_requests!(@step [
            $($done)*
            $( $(#[$m])* $v { $($f)* }, )*
        ] [$($rest)*]);
    };
    (@step [$($done:tt)*] [@group ($($shared:tt)+) { $($variants:tt)* } $($rest:tt)*]) => {
        define_requests!(@emit [$($done)*] ($($shared)+) [$($variants)*] [$($rest)*]);
    };
    (@emit [$($done:tt)*] ($($shared:tt)+) [] [$($rest:tt)*]) => {
        define_requests!(@step [$($done)*] [$($rest)*]);
    };
    (@emit [$($done:tt)*] ($($shared:tt)+) [
        $(#[$m1:meta])* $v1:ident { $($f1:tt)* },
        $(#[$m2:meta])* $v2:ident { $($f2:tt)* },
        $(#[$m3:meta])* $v3:ident { $($f3:tt)* },
        $(#[$m4:meta])* $v4:ident { $($f4:tt)* }
        $(, $($more:tt)*)?
    ] [$($rest:tt)*]) => {
        define_requests!(@emit [
            $($done)*
            $(#[$m1])* $v1 { $($shared)+ $($f1)* },
            $(#[$m2])* $v2 { $($shared)+ $($f2)* },
            $(#[$m3])* $v3 { $($shared)+ $($f3)* },
            $(#[$m4])* $v4 { $($shared)+ $($f4)* },
        ] ($($shared)+) [$($($more)*)?] [$($rest)*]);
    };
    (@emit [$($done:tt)*] ($($shared:tt)+) [
        $(#[$m:meta])* $v:ident { $($f:tt)* }
        $(, $($more:tt)*)?
    ] [$($rest:tt)*]) => {
        define_requests!(@emit [
            $($done)*
            $(#[$m])* $v { $($shared)+ $($f)* },
        ] ($($shared)+) [$($($more)*)?] [$($rest)*]);
    };
    ($($groups:tt)*) => {
        define_requests!(@step [] [$($groups)*]);
    };
}

define_requests! {
    @group (
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    ) {
        ResolveEditorKeystoreDraftSelections {
            expected_binding: String,
            keystore: Box<crate::section::preview::EditorKeystoreDraft>,
            since_step: usize,
            values: Vec<Option<String>>,
        },
        ReadEditorKeystoreDraft {
            expected_binding: String,
            keystore: Box<crate::section::preview::EditorKeystoreDraft>,
        },
        PlanEditorKeystoreDraftRename {
            expected_binding: String,
            source_path: std::path::PathBuf,
            line: usize,
            expected_raw_line: String,
            name: String,
            keystore: Option<Box<crate::section::preview::EditorKeystoreDraft>>,
        },
        PreviewEditorKeystoreDraft {
            expected_binding: Option<String>,
            keystore: Option<Box<crate::section::preview::EditorKeystoreDraft>>,
        },
        PlanEditorProxyKeystoreEdit {
            expected_binding: String,
            node: Box<crate::section::preview::EditorProxySaveDraft>,
            keystore: Box<crate::section::preview::EditorKeystoreDraft>,
            #[serde(default)]
            acknowledge_shared_references: bool,
        },
        PrepareCachedNamedTunnelCopyGraph {
            section: spike_core::profile::LinkedProfileSection,
            new_name: String,
            expected_binding: Option<String>,
        },
        PrepareCachedProfileGraphCopy {
            target: std::path::PathBuf,
            expected_binding: Option<String>,
            #[serde(default)]
            sections: Vec<spike_core::profile::LinkedProfileSection>,
        },
        CachedNamedTunnelProxyContext {
            definition: ProxyDefinition,
            expected_binding: Option<String>,
        },
        CachedNamedSectionNames {
            section: String,
            expected_binding: Option<String>,
        },
        RuleResourceErrorIds {},
        ValidateCachedDocument { expected_binding: Option<String> },
        PrepareCachedLinkedCopy {
            sections: Vec<spike_core::profile::LinkedProfileSection>,
            expected_binding: String,
        },
        ValidateCachedDocumentEdit {
            edited_paths: Vec<std::path::PathBuf>,
            expected_guard: Option<String>,
            allowed_error_ids: Option<Vec<String>>,
        },
        ValidateCachedSection {
            section: String,
            arg: Option<String>,
            expected_binding: Option<String>,
        },
        CachedSectionView {
            section: String,
            arg: Option<String>,
            expected_binding: Option<String>,
        },
        CachedSourceDocument {
            section: String,
            arg: Option<String>,
            source_id: String,
            expected_binding: String,
        },
        CachedRuleResource {
            expected_binding: String,
            declaration: crate::RuleResourceViewRequest,
        },
        ValidateCachedRuleResourceChanges {
            environment_binding: String,
            documents: Vec<spike_core::profile::PolicyFileEdit>,
            ruleset_name: Option<String>,
        },
    }
    @group (
        path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        section: spike_core::profile::LinkedProfileSection,
        expected_binding: Option<String>,
    ) {
        PlanCachedProfileUnlink {},
        PrepareCachedProfileSectionGraph {},
        PrepareCachedProfileSectionUnlink {},
    }
    @group (
        path: std::path::PathBuf,
        proxy_path: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
        definition: ProxyDefinition,
    ) {
        PrepareCopiedNamedTunnelProxyGraph {},
        PrepareNamedTunnelProxyCopy {},
        PrepareCopiedNamedTunnelProxy {},
        PrepareNewNamedTunnelProxy {},
        CachedNamedTunnelProxySources { expected_binding: Option<String> },
    }
    @group (
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    ) {
        CachedLocalRuleResource {
            expected_binding: Option<String>,
            namespace_binding: Option<String>,
            resource: crate::LocalRuleResourceSnapshotRequest,
        },
        CachedEditableRuleResource {
            expected_binding: Option<String>,
            request: crate::NestedRuleResourceReadRequest,
        },
        CachedRuleResourceSources {
            expected_binding: String,
            request: crate::RuleResourceSourceRequest,
        },
        PlanCachedRuleResourceEdit {
            expected_binding: String,
            request: crate::NestedRuleResourceEditRequest,
        },
        PlanCachedProfileRename {
            #[serde(flatten)]
            request: crate::section::preview::CachedProfileRenameRequest,
        },
        ValidateCachedProfileRenamePlan {
            plan: crate::section::preview::CachedProfileRenamePlan,
            protected_paths: Vec<std::path::PathBuf>,
        },
        ValidateCachedProfileRenameResult {
            plan: crate::section::preview::CachedProfileRenamePlan,
            identities: std::collections::BTreeMap<std::path::PathBuf, Option<[u64; 2]>>,
        },
        PlanCachedFileEntryRename {
            #[serde(flatten)]
            request: crate::section::preview::CachedEntryRenameRequest,
        },
        PlanCachedFilePolicyDelete {
            #[serde(flatten)]
            request: crate::section::preview::CachedEntryDeleteRequest,
        },
    }
    @group (
        state_dir: std::path::PathBuf,
        cache_dir: std::path::PathBuf,
        installed_dir: Option<std::path::PathBuf>,
    ) {
        InspectUnusedTailscaleIdentities { profiles: Vec<std::path::PathBuf> },
        ReclaimUnusedTailscaleIdentities {
            profiles: Vec<std::path::PathBuf>,
            plan: String,
        },
        LinkRenamedTailscaleIdentities {
            from: std::path::PathBuf,
            to: std::path::PathBuf,
        },
        UnlinkRenamedTailscaleIdentities {
            kept: std::path::PathBuf,
            dropped: std::path::PathBuf,
        },
    }
    @group (
        id: u64,
        published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
        restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
    ) {
        VerifyCachedNamedTunnelCopySave {
            #[serde(default)]
            cache_handoff: bool,
        },
        VerifyCachedProfileSectionGraph {
            #[serde(default)]
            cache_handoff: bool,
        },
        VerifyCachedProfileGraphCopy {},
        VerifyCachedManagedProfileGraph {},
    }
    @group (
        source: String,
        changes: Vec<spike_core::profile::ProfileValueChange>,
        declarations: Vec<spike_core::profile::ProfileEntryValueChange>,
    ) {
        UpdatePonteSource {},
        UpdateSnellServerSource {},
        UpdateDhcpSource {},
        UpdateTestingSource {
            #[serde(default)]
            fragment: bool,
        },
        UpdateTailscaleSource {
            name: String,
            #[serde(default)]
            fragment: bool,
        },
        UpdateMtprotoSource {
            #[serde(default)]
            fragment: bool,
        },
        UpdateWireguardSource {
            name: String,
            #[serde(default)]
            blocks: Vec<spike_core::runtime::WireGuardBlockChange>,
            #[serde(default)]
            fragment: bool,
        },
    }
    @group (
        source: String,
        line: usize,
        expected_raw_line: String,
    ) {
        SetRulesetResourceEntryEnabled { enabled: bool },
        UpdateScriptEntry {
            name: String,
            definition: spike_core::runtime::ScriptEditorDefinition,
        },
        DeleteScriptEntry {},
        MoveScriptEntry { direction: i32 },
        UpdateHostEntry { definition: spike_core::profile::HostDefinition },
        DeleteHostEntry {},
        MoveHostEntry { direction: i32 },
        UpdateRuleEntry { definition: spike_core::profile::RuleDefinition },
        DeleteRuleEntry {},
        MoveRuleEntry { direction: i32 },
        SetRuleEntryEnabled { enabled: bool },
        PreviewPolicyRename { name: String },
        RenamePolicy {
            name: String,
            #[serde(default)]
            allow_external_references: bool,
        },
        DuplicateGroupEntry { name: String, definition: GroupDefinition },
        DeleteGroupEntry {},
        UpdateGroupEntry { definition: GroupDefinition },
        UpdateProxyEntry { definition: ProxyDefinition },
        DuplicateProxyEntry { name: String, definition: ProxyDefinition },
        DeleteProxyEntry {},
    }
    @group (
        path: std::path::PathBuf,
        source_path: std::path::PathBuf,
        line: usize,
        expected_raw_line: String,
    ) {
        ReadScriptSource {},
        PlanScriptSourceEdit {
            expected_sha256: String,
            expected_script_path: std::path::PathBuf,
            content: String,
        },
        PlanFilePolicyRename { name: String },
        PlanFileKeystoreRename { name: String },
    }
    @group (
        source: String,
        mixed_port_override: Option<u16>,
        startup_overrides: Option<crate::GeneralProxyListenerOverrides>,
    ) {
        MigrateGeneralProxyListeners {},
        GeneralProxyRemoteAccess {},
        SetGeneralProxyRemoteAccess { enabled: bool },
    }
    @group (protocol: spike_core::profile::ProxyListenProtocol,) {
        ProxyListenEntries { value: String },
        SerializeProxyListenEntries { baseline: String, addresses: Vec<String> },
        ProxyListenerFields { value: String },
        SerializeProxyListenerFields {
            baseline: String,
            listeners: Vec<spike_core::profile::ProxyListenerFields>,
        },
        ProxyListenerRemoteAccess { value: String },
        SetProxyListenerRemoteAccess { baseline: String, enabled: bool },
    }
    @group (id: u64,) {
        ReleaseCachedNamedTunnelCopy {},
        ReleaseCachedProfileSectionGraph {},
        ReleaseCachedProfileGraphCopy {},
        #[cfg(any(unix, windows))]
        VerifyCachedManagedProfileGraphRollback {},
        ReleaseCachedManagedProfileGraph {},
    }
    @group (source: String,) {
        SsidSettingEntries {},
        PonteEntries {},
        SnellServerEntries {},
        DhcpEntries {},
        TestingEntries {},
        MtprotoEntries {},
        KeystoreEntries {},
        RewriteSourceConfiguration {},
        DomainSetEntries {},
        RulesetResourceEntries {},
        RulesetResourceDisabledEntries {},
        MitmSourceConfiguration {},
        MitmEntries {},
        ModuleSourceInfo {},
        HostEntries {},
        RuleEntries {},
        RuleNotes {},
        GeneralEntries {},
        GeneralServicePreview {},
        LocalDocumentCopy {},
        LinkedDocumentSections {},
        DocumentInfo {},
        GroupEntries {},
        ProxyEntries {},
    }
    @group (path: std::path::PathBuf,) {
        FileMitmCaMaterial {},
        FileErrors {},
        FilePolicyNames {},
        FileClientCertificateNames {},
        FileSshPrivateKeyNames {},
        FileWireguardPrivateKeyNames {},
        FileDnsScriptNames {},
        PlanProfileImport {},
    }
    @group () {
        VerifyEditorProxyKeystoreEdit {
            plan: Box<crate::section::preview::EditorProxyKeystoreEditPlan>,
            published: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
            restored: Option<Vec<crate::profile_source_edit::PublishedProfileSource>>,
            #[serde(default)]
            runtime_reloaded: bool,
        },
        RebindNamedTunnelCopyAfterRollback {
            id: u64,
            proxy_path: std::path::PathBuf,
            definition: ProxyDefinition,
            restored: Vec<crate::profile_source_edit::PublishedProfileSource>,
            #[serde(default)]
            cache_handoff: bool,
        },
        PrepareCachedNamedTunnelCopySave {
            id: u64,
            draft: Box<crate::named_tunnel::sources::BoundNamedTunnelProxyDraft>,
            keystore: Option<Box<crate::section::preview::EditorKeystoreDraft>>,
            #[serde(default)]
            acknowledge_shared_keystore: bool,
        },
        PreviewCachedNamedTunnelCopyKeystore {
            id: u64,
            draft: Box<crate::named_tunnel::sources::BoundNamedTunnelProxyDraft>,
            keystore: Box<crate::section::preview::EditorKeystoreDraft>,
        },
        PrepareCachedManagedProfileGraph {
            request: crate::unlink::transaction::CachedManagedLinkedCopyRequest,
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
        VerifyCachedProfileUnlink {
            plan: crate::unlink::transaction::CachedProfileUnlinkPlan,
            published_identity: Option<[u64; 2]>,
        },
        VerifyCachedProfileUnlinkPublication {
            plan: crate::unlink::transaction::CachedProfileUnlinkPlan,
            published_identity: [u64; 2],
        },
        PlanBoundCopiedNamedTunnelProxyEdit {
            original_name: String,
            request: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        },
        RebindCachedNamedTunnelProxySourcesAfterRollback {
            envelope: crate::section::preview::CachedNamedTunnelProxyEditPlan,
            restored: Vec<crate::named_tunnel::sources::PublishedNamedTunnelSource>,
            proxy_path: std::path::PathBuf,
            definition: ProxyDefinition,
            expected_binding: String,
            #[serde(default)]
            runtime_reloaded: bool,
        },
        PlanCachedNamedTunnelProxyEdit {
            cache_dir: std::path::PathBuf,
            expected_namespace_binding: String,
            request: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        },
        PlanCachedCopiedNamedTunnelProxyEdit {
            cache_dir: std::path::PathBuf,
            expected_namespace_binding: String,
            original_name: String,
            request: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        },
        VerifyCachedNamedTunnelProxyEdit {
            envelope: crate::section::preview::CachedNamedTunnelProxyEditPlan,
            published: Option<Vec<crate::named_tunnel::sources::PublishedNamedTunnelSource>>,
        },
        VerifyCachedNamedTunnelProxyEditPublication {
            envelope: crate::section::preview::CachedNamedTunnelProxyEditPlan,
            published: Vec<crate::named_tunnel::sources::PublishedNamedTunnelSource>,
        },
        NamedTunnelProxySources {
            profile_path: std::path::PathBuf,
            proxy_path: std::path::PathBuf,
            definition: ProxyDefinition,
            installed_dir: Option<std::path::PathBuf>,
        },
        PlanBoundNamedTunnelProxyEdit {
            #[serde(flatten)]
            request: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        },
        VerifyNamedTunnelProxyEditSources {
            plan: crate::named_tunnel::sources::BoundNamedTunnelProxyEditPlan,
            published: Option<Vec<crate::named_tunnel::sources::PublishedNamedTunnelSource>>,
        },
        RebindNamedTunnelProxySourcesAfterRollback {
            profile_path: std::path::PathBuf,
            proxy_path: std::path::PathBuf,
            definition: ProxyDefinition,
            installed_dir: Option<std::path::PathBuf>,
            plan: crate::named_tunnel::sources::BoundNamedTunnelProxyEditPlan,
            restored: Vec<crate::named_tunnel::sources::PublishedNamedTunnelSource>,
            expected_binding: String,
        },
        PlanNamedTunnelProxyEdit {
            #[serde(flatten)]
            request: crate::named_tunnel::editor::NamedTunnelProxyDraft,
        },
        TestingSchema {},
        DhcpSchema {},
        SnellServerSchema {},
        PonteSchema {},
        SsidSettingSchema {},
        ParseSsidSetting { body: String },
        SerializeSsidSetting { definition: spike_core::profile::SsidSettingDefinition },
        SsidSettingFormValues { definition: spike_core::profile::SsidSettingDefinition },
        UpdateSsidSettingForm {
            definition: spike_core::profile::SsidSettingDefinition,
            changes: Vec<spike_core::profile::SsidSettingFormChange>,
        },
        EditSsidSettingEntry {
            source: String,
            mutation: spike_core::profile::RewriteProfileMutation,
        },
        ValidatePonteFile { path: String },
        ValidateSnellServerFile { path: String },
        ValidateDhcpFile { path: String },
        ValidateTestingFile { path: String },
        TailscaleSchema {},
        TailscaleEntries { source: String, name: String },
        ValidateTailscaleFile { path: String, name: String },
        MtprotoSchema {},
        ValidateMtprotoFile { path: String },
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
        ParseWireguardPeers { value: String },
        SerializeWireguardPeers { peers: Vec<spike_core::runtime::WireGuardPeerEditorDefinition> },
        ValidateWireguardFile { path: String, name: String },
        ImportKeystoreFile {
            path: String,
            kind: String,
            password: Option<String>,
        },
        KeystoreFormValues { definition: spike_core::profile::KeystoreDefinition },
        UpdateKeystoreFields {
            definition: spike_core::profile::KeystoreDefinition,
            changes: std::collections::BTreeMap<String, Option<String>>,
        },
        ParseKeystoreDefinition { body: String },
        SerializeKeystoreDefinition { definition: spike_core::profile::KeystoreDefinition },
        EditKeystoreEntry {
            source: String,
            mutation: spike_core::profile::KeystoreProfileMutation,
        },
        RewriteFormSchema { section: String },
        NewRewriteForm { section: String },
        ParseRewriteForm { section: String, body: String },
        SerializeRewriteForm {
            section: String,
            definition: spike_core::runtime::RewriteFormDefinition,
        },
        RewriteEntries {
            source: String,
            section: String,
            #[serde(default)]
            include_disabled: bool,
        },
        ValidateRewriteBody { section: String, body: String },
        EditRewriteEntry {
            source: String,
            section: String,
            mutation: spike_core::profile::RewriteProfileMutation,
        },
        ScriptEditorEnvironment {
            mock_type: String,
            declaration: Option<String>,
        },
        DomainSetSchema {},
        SerializeDomainSet { definition: spike_core::profile::RulesetDefinition },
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
        EditRulesetResourceEntry {
            source: String,
            mutation: spike_core::profile::RulesetProfileMutation,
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
        ValidateScriptSourceSyntax { content: String },
        PlanScriptSourceCopy {
            #[serde(flatten)]
            request: spike_core::runtime::ScriptSourceCopyRequest,
        },
        GenerateMitmCa {},
        InspectMitmCa { material: spike_core::runtime::MitmCaMaterial },
        MitmSchema {},
        UpdateMitmValues {
            source: String,
            changes: Vec<spike_core::profile::ProfileValueChange>,
        },
        UpdateMitmEntryValues {
            source: String,
            changes: Vec<spike_core::profile::ProfileEntryValueChange>,
        },
        ScriptEntries { source: String, section: Option<String> },
        ScriptSchema {},
        SerializeScript { definition: spike_core::runtime::ScriptEditorDefinition },
        AddScriptEntry {
            source: String,
            name: String,
            definition: spike_core::runtime::ScriptEditorDefinition,
            section: String,
            before_line: Option<usize>,
            expected_raw_line: Option<String>,
        },
        SerializeHost { definition: spike_core::profile::HostDefinition },
        AddHostEntry {
            source: String,
            definition: spike_core::profile::HostDefinition,
            before_line: Option<usize>,
            expected_raw_line: Option<String>,
        },
        RuleSchema {},
        RulesetSchema {},
        RulesetEntries { source: String, name: String },
        SerializeRuleset { definition: spike_core::profile::RulesetDefinition },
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
        RuleModifiers { body: String },
        SerializeRule { definition: spike_core::profile::RuleDefinition },
        AddRuleEntry {
            source: String,
            definition: spike_core::profile::RuleDefinition,
            before_line: Option<usize>,
            expected_raw_line: Option<String>,
            #[serde(default)]
            comment: Option<String>,
        },
        UpdateGeneralValues {
            source: String,
            changes: Vec<GeneralValueChange>,
        },
        GeneralSchema {},
        ParseControllerAccess { value: String },
        SerializeControllerAccess { host: String, port: String, password: String },
        UpdateGeneralEntryValues {
            source: String,
            changes: Vec<GeneralEntryValueChange>,
        },
        ValidateGeneralValues {
            values: std::collections::BTreeMap<String, String>,
            source: Option<String>,
        },
        NewDocument {},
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
        ValidateDocumentEdit { original: String, source: String },
        FileEditorNamespaceInfo {
            path: std::path::PathBuf,
            installed_dir: Option<std::path::PathBuf>,
        },
        PrepareCachedManagedLinkedCopy {
            request: crate::unlink::transaction::CachedManagedLinkedCopyRequest,
        },
        InitializeBoundManagedLinkedDocument {
            request: crate::unlink::transaction::CachedManagedLinkedCopyRequest,
            candidate_path: std::path::PathBuf,
            candidate_identity: [u64; 2],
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
        PlanProfileTrash {
            directory: std::path::PathBuf,
            path: std::path::PathBuf,
            protected_paths: Vec<std::path::PathBuf>,
        },
        ValidateProfileTrashPlan {
            plan: crate::file::management::ProfileTrashPlan,
            protected_paths: Vec<std::path::PathBuf>,
        },
        PlanProfileRename {
            directory: std::path::PathBuf,
            path: std::path::PathBuf,
            name: String,
            protected_paths: Vec<std::path::PathBuf>,
        },
        ValidateProfileRenamePlan {
            plan: crate::file::rename::ProfileRenamePlan,
            protected_paths: Vec<std::path::PathBuf>,
        },
        PlanFilePolicyDelete {
            path: String,
            source_path: String,
            line: usize,
            expected_raw_line: String,
        },
        ValidateSectionEdit {
            original: String,
            source: String,
            section: String,
            arg: Option<String>,
        },
        DeleteNamedSection { source: String, section: String, name: String },
        AddGroupEntry { source: String, name: String, definition: GroupDefinition },
        GroupSchema {},
        ParseGroup { body: String },
        SerializeGroup { definition: GroupDefinition },
        GroupMemberSelection { definition: GroupDefinition },
        GroupNetworkConditions { definition: GroupDefinition },
        ReplaceGroupNetworkConditions {
            definition: GroupDefinition,
            conditions: Vec<(String, String)>,
        },
        ProxySchema {},
        ImportShareLinks { text: String },
        ShareableProxyLine { path: std::path::PathBuf, name: String },
        MixedSectionEntries { path: std::path::PathBuf, section: String },
        PlanMixedSectionEdit {
            path: std::path::PathBuf,
            section: String,
            mutation: spike_core::profile::MixedSectionMutation,
        },
        ProxyEditorPresentation { definition: ProxyDefinition },
        ParseProxyHeaders { value: String },
        SerializeProxyHeaders { headers: Vec<[String; 2]> },
        ParseWebsocketHeaders { value: String },
        SerializeWebsocketHeaders { headers: Vec<[String; 2]> },
        ParseProxy { body: String },
        SerializeProxy { definition: ProxyDefinition },
        AddProxyEntry { source: String, name: String, definition: ProxyDefinition },
    }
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
    match section_dispatch::dispatch(request)? {
        section_dispatch::SectionDispatch::Done(value) => Ok(value),
        section_dispatch::SectionDispatch::Continue(request) => cached_dispatch::dispatch(*request),
    }
}

#[cfg(test)]
mod tests;
