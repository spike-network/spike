//! Snapshot state shared by the data plane and control plane.

mod builder;
mod facts;

pub(super) use builder::{
    SnapshotLoadOptions, apply_group_selections, load_snapshot, load_snapshot_at_revision,
    log_selection_warning_entries, log_selection_warnings,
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

/// Immutable snapshot swapped on reload.
pub struct RuntimeSnapshot {
    pub revision: u64,
    pub profile: Arc<crate::profile::Profile>,
    pub general: Arc<GeneralSettings>,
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
    pub(crate) provider_refresh: ProviderRefreshPlan,
    pub(crate) testing: crate::profile::TestingConfig,
    pub(crate) http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    pub(crate) scripts: Arc<crate::runtime::script::ScriptRuntime>,
    reload_facts: std::sync::OnceLock<facts::ReloadFacts>,
}

#[derive(Debug)]
pub(crate) struct SelectionWarning {
    source: &'static str,
    group: Option<String>,
    member: Option<String>,
    detail: String,
}

#[derive(Clone)]
pub(crate) struct RuntimeStores {
    pub(super) profile: PathBuf,
    pub(super) selection: Arc<SelectionStore>,
    pub(super) group_runtime: Arc<GroupRuntimeStore>,
    pub(super) fake_ip: Arc<FakeIpStore>,
    pub(super) device: Arc<DeviceStore>,
}

impl RuntimeStores {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Self {
        let (selection, group_runtime, fake_ip, device) = tokio::join!(
            SelectionStore::open(profile, state_root),
            GroupRuntimeStore::open(profile, state_root),
            FakeIpStore::open(profile, state_root),
            DeviceStore::open(profile, state_root)
        );
        Self {
            profile: profile.to_path_buf(),
            selection,
            group_runtime,
            fake_ip,
            device,
        }
    }
}

impl RuntimeSnapshot {
    pub(super) fn reload_facts(
        &self,
        options: &crate::runtime::EffectiveConfigOptions,
    ) -> anyhow::Result<&facts::ReloadFacts> {
        facts::reload_facts(self, options)
    }
}
