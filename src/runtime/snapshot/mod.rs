//! Snapshot state shared by the data plane and control plane.

mod builder;
pub(crate) mod control_tls;
mod facts;
mod network;

pub use builder::load_editor_publication_snapshot;
pub use builder::load_editor_snapshot_with_draft;
pub use builder::load_publication_runtime_snapshot;

pub use builder::load_snapshot_at_revision;
pub use builder::{EditorPreview, SnapshotLoadOptions};
pub(super) use builder::{
    StartupSnapshotOptions, apply_group_selections, load_snapshot, log_selection_warning_entries,
    log_selection_warnings,
};

use crate::runtime::capture::gateway::GatewayRuntimePolicy;
use crate::runtime::dns::{DnsResolver, HijackServers};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::provider::refresh::ProviderRefreshPlan;
use crate::runtime::router::Router;
use crate::runtime::state::{DeviceStore, FakeIpStore, GroupRuntimeStore, SelectionStore};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct ActiveRemoteFetchRouter {
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    geoip: Arc<GeoDb>,
}

impl crate::runtime::provider::remote_cache::RemoteFetchRouter for ActiveRemoteFetchRouter {
    fn engine_identity(&self) -> usize {
        Arc::as_ptr(&self.engine) as usize
    }

    fn dial_options(&self) -> crate::runtime::outbound::DialOptions {
        self.engine.dial_options()
    }

    fn match_route(
        &self,
        meta: &crate::runtime::network::RequestMeta,
        resolved: crate::runtime::outbound::ResolvedAddresses,
    ) -> crate::runtime::provider::remote_cache::RemoteRouteMatch {
        let route =
            self.router
                .match_meta_with_resolved_addresses(meta, Some(&self.geoip), resolved);
        crate::runtime::provider::remote_cache::RemoteRouteMatch {
            policy: route.policy,
            rule_type: route.rule_type,
            resolved_addresses: route.resolved_addresses,
        }
    }

    fn explain_policy_error<'a>(
        &'a self,
        policy: &'a str,
        host: &'a str,
        protocol: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>> {
        Box::pin(async move {
            self.engine
                .explain_policy(policy, host, protocol)
                .await
                .error
        })
    }

    fn dial_with_resolution<'a>(
        &'a self,
        policy: &'a str,
        host: &'a str,
        port: u16,
        resolved: crate::runtime::outbound::ResolvedAddresses,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = anyhow::Result<spike_transport::AnyStream>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.engine
                .dial_with_resolution(policy, host, port, resolved, None, None)
                .await
        })
    }
}

impl crate::runtime::provider::remote_cache::RemoteFetchPolicy {
    pub(crate) fn active(
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
    ) -> Self {
        let metrics = engine.runtime_metrics();
        Self::with_routing(
            metrics,
            Arc::new(ActiveRemoteFetchRouter {
                router,
                engine,
                geoip,
            }),
        )
    }
}

/// Script event queued for background execution with the owning snapshot kept alive.
pub struct ScriptEvent {
    pub name: &'static str,
    pub data: serde_json::Value,
    // Keep the committed revision's dependencies alive until its event finishes.
    pub snapshot: Arc<RuntimeSnapshot>,
}

/// Immutable snapshot swapped on reload.
pub struct RuntimeSnapshot {
    pub(crate) remote_include_resources:
        Vec<crate::runtime::provider::remote_include::RemoteIncludeResource>,
    cache_generation: Option<Arc<crate::runtime::provider::cache_generation::CacheGeneration>>,
    pub revision: u64,
    pub profile: Arc<crate::profile::Profile>,
    pub(crate) ruleset_resources: Vec<crate::profile::RemoteRuleset>,
    pub(crate) ruleset_source_references: crate::profile::RulesetSourceReferences,
    pub ruleset_content_binding: blake3::Hash,
    pub remote_profile_documents: crate::runtime::provider::remote_include::RemoteProfileDocuments,
    pub remote_rule_documents: Option<std::collections::HashMap<String, String>>,
    pub general: Arc<GeneralSettings>,
    pub(crate) network_setting: Option<crate::runtime::ssid_setting::ResolvedNetworkSetting>,
    pub network_context: Option<Arc<crate::profile::SubnetNetwork>>,
    pub router: Arc<Router>,
    pub engine: Arc<PolicyEngine>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub(crate) process_metadata: Arc<crate::runtime::process::ProcessMetadataResolver>,
    pub(crate) client_metadata: Arc<crate::runtime::client_metadata::ClientMetadataResolver>,
    pub(crate) devices: Arc<crate::runtime::device::DeviceRegistry>,
    pub(crate) gateway: Option<Arc<GatewayRuntimePolicy>>,
    pub profile_path: PathBuf,
    pub loaded_at_unix: u64,
    /// hijack-dns listeners; aborted on reload when this snapshot is replaced.
    pub hijack: HijackServers,
    /// Optional Telegram MTProxy inbound (`[MTProto]`).
    pub mtproto: Option<Arc<crate::runtime::inbound::mtproto::MtprotoRuntime>>,
    pub(crate) port_forwarding: Arc<[crate::profile::PortForwardingConfig]>,
    pub(crate) control_tls: Option<Arc<rustls::ServerConfig>>,
    pub(crate) selection_warnings: Vec<SelectionWarning>,
    pub provider_refresh: ProviderRefreshPlan,
    pub(crate) testing: crate::profile::TestingConfig,
    pub http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    pub(crate) ip_rewrite: Arc<crate::profile::IpRewriteRules>,
    pub scripts: Arc<crate::runtime::script::ScriptRuntime>,
    pub panels: crate::runtime::panel::Panels,
    reload_facts: std::sync::OnceLock<facts::ReloadFacts>,
}

impl crate::runtime::inbound::InboundSnapshot for RuntimeSnapshot {
    fn general(&self) -> &Arc<GeneralSettings> {
        &self.general
    }

    fn router(&self) -> &Arc<Router> {
        &self.router
    }

    fn engine(&self) -> &Arc<PolicyEngine> {
        &self.engine
    }

    fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    fn geoip(&self) -> &Arc<GeoDb> {
        &self.geoip
    }

    fn http_inspect(&self) -> &Arc<crate::runtime::http_inspect::HttpInspectConfig> {
        &self.http_inspect
    }
}

impl crate::runtime::capture::CaptureSnapshot for RuntimeSnapshot {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn general(&self) -> &Arc<GeneralSettings> {
        &self.general
    }

    fn ip_rewrite(&self) -> &Arc<crate::profile::IpRewriteRules> {
        &self.ip_rewrite
    }

    fn router(&self) -> &Arc<Router> {
        &self.router
    }

    fn engine(&self) -> &Arc<PolicyEngine> {
        &self.engine
    }

    fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    fn geoip(&self) -> &Arc<GeoDb> {
        &self.geoip
    }

    fn http_inspect(&self) -> &Arc<crate::runtime::http_inspect::HttpInspectConfig> {
        &self.http_inspect
    }

    fn gateway(&self) -> Option<&Arc<GatewayRuntimePolicy>> {
        self.gateway.as_ref()
    }

    fn devices(&self) -> &Arc<crate::runtime::device::DeviceRegistry> {
        &self.devices
    }

    fn process_metadata(&self) -> &Arc<crate::runtime::process::ProcessMetadataResolver> {
        &self.process_metadata
    }

    fn client_metadata(&self) -> &Arc<crate::runtime::client_metadata::ClientMetadataResolver> {
        &self.client_metadata
    }
}

#[derive(Debug)]
pub(crate) struct SelectionWarning {
    source: &'static str,
    group: Option<String>,
    member: Option<String>,
    detail: String,
}

#[derive(Clone)]
pub struct RuntimeStores {
    /// Capture the identity at open time; a profile alias may later be retargeted.
    pub profile: PathBuf,
    pub selection: Arc<SelectionStore>,
    pub group_runtime: Arc<GroupRuntimeStore>,
    pub fake_ip: Arc<FakeIpStore>,
    pub device: Arc<DeviceStore>,
}

impl RuntimeStores {
    pub async fn is_profile(&self, profile: &Path) -> bool {
        tokio::fs::canonicalize(profile)
            .await
            .is_ok_and(|candidate| self.profile == candidate)
    }

    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Self {
        Self::open_with_activity(profile, state_root, true).await
    }

    pub async fn open_for_reload(profile: &Path, state_root: &Path) -> Self {
        Self::open_with_activity(profile, state_root, false).await
    }

    pub async fn open_for_editor(profile: &Path, state_root: &Path) -> Self {
        let identity = tokio::fs::canonicalize(profile)
            .await
            .unwrap_or_else(|_| profile.to_path_buf());
        let (selection, group_runtime, fake_ip, device) = tokio::join!(
            SelectionStore::open(&identity, state_root),
            GroupRuntimeStore::open(&identity, state_root),
            FakeIpStore::open_read_only(&identity, state_root),
            DeviceStore::open(&identity, state_root)
        );
        Self {
            profile: identity,
            selection,
            group_runtime,
            fake_ip,
            device,
        }
    }

    async fn open_with_activity(profile: &Path, state_root: &Path, active: bool) -> Self {
        let identity = tokio::fs::canonicalize(profile)
            .await
            .unwrap_or_else(|_| profile.to_path_buf());
        let (selection, group_runtime, fake_ip, device) = tokio::join!(
            SelectionStore::open(&identity, state_root),
            GroupRuntimeStore::open(&identity, state_root),
            async {
                if active {
                    FakeIpStore::open(&identity, state_root).await
                } else {
                    FakeIpStore::open_inactive(&identity, state_root).await
                }
            },
            DeviceStore::open(&identity, state_root)
        );
        Self {
            profile: identity,
            selection,
            group_runtime,
            fake_ip,
            device,
        }
    }
}

impl RuntimeSnapshot {
    /// This profile captures differently from the attached host-managed TUN.
    pub(crate) fn capture_restart_required(&self) -> bool {
        self.gateway
            .as_ref()
            .is_some_and(|gateway| gateway.capture_restart_required())
    }

    pub async fn prepare_remote_cache(&self) -> anyhow::Result<()> {
        if let Some(generation) = &self.cache_generation {
            let generation = Arc::clone(generation);
            tokio::task::spawn_blocking(move || generation.prepare_commit()).await??;
        }
        Ok(())
    }

    pub(crate) fn take_provider_load_outcomes(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::ProviderLoadOutcome> {
        self.cache_generation
            .as_ref()
            .map(|generation| generation.provider_loads().take())
            .unwrap_or_default()
    }

    pub(crate) fn provider_load_generation(
        &self,
    ) -> Option<Arc<crate::runtime::provider::cache_generation::CacheGeneration>> {
        self.cache_generation.clone()
    }

    /// Directory of the cache generation this snapshot will publish, if any.
    pub(crate) fn staged_cache_dir(&self) -> Option<&std::path::Path> {
        self.cache_generation
            .as_deref()
            .map(crate::runtime::provider::cache_generation::CacheGeneration::directory)
    }

    pub(crate) fn commit_remote_cache(&self) -> anyhow::Result<()> {
        if let Some(generation) = &self.cache_generation {
            generation.commit()?;
        }
        Ok(())
    }

    pub(super) fn reload_facts(
        &self,
        options: &crate::runtime::EffectiveConfigOptions,
    ) -> anyhow::Result<&facts::ReloadFacts> {
        facts::reload_facts(self, options)
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn editor_runtime_stores_never_activate_a_fake_ip_writer() {
    let root = std::env::temp_dir().join(format!(
        "spike-editor-stores-{:032x}",
        rand::random::<u128>()
    ));
    crate::runtime::directories::ensure_private_directory(&root).unwrap();
    let profile = root.join("Profile.conf");
    let alias = root.join("Alias.conf");
    let source = "[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&profile, source).unwrap();
    std::os::unix::fs::symlink(&profile, &alias).unwrap();
    let state = root.join("state");
    let stores = RuntimeStores::open_for_editor(&alias, &state).await;
    assert!(stores.is_profile(&profile).await);
    assert!(stores.is_profile(&alias).await);
    stores.fake_ip.activate();
    assert!(stores.fake_ip.replace(&[]).await.is_err());
    assert!(stores.fake_ip.clear().await.is_err());
    stores.fake_ip.flush().await.unwrap();
    assert!(!state.exists());
    assert_eq!(std::fs::read_to_string(&profile).unwrap(), source);
    drop(stores);
    assert!(!state.exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn runtime_stores_match_canonical_profile_aliases() {
    let root = std::env::temp_dir().join(format!("spike-store-alias-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&root).unwrap();
    let profile = root.join("a.conf");
    let alias = root.join("alias.conf");
    let other = root.join("other.conf");
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    std::fs::write(&other, "[Rule]\nFINAL,DIRECT\n").unwrap();
    std::os::unix::fs::symlink(&profile, &alias).unwrap();
    let stores = RuntimeStores::open(&alias, &root.join("state")).await;
    assert!(stores.is_profile(&profile).await);
    assert!(stores.is_profile(&alias).await);
    assert!(!stores.is_profile(&other).await);
    std::fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&other, &alias).unwrap();
    assert!(!stores.is_profile(&alias).await);
    assert!(stores.is_profile(&profile).await);
    std::fs::remove_file(&profile).unwrap();
    std::os::unix::fs::symlink(&other, &profile).unwrap();
    assert!(!stores.is_profile(&profile).await);
    stores.fake_ip.prepare_retirement().await.commit();
    std::fs::remove_dir_all(root).unwrap();
}
