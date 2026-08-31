//! Shared runtime state + control API (reload, select, rule match).

pub(crate) mod client;
pub(crate) mod compat;
pub(crate) mod doctor;
pub(crate) mod effective;
pub(crate) mod events;
pub(crate) mod readiness;
pub(crate) mod socket;
pub(crate) mod tls;

use crate::profile::ParseOptions;
use crate::runtime::capture::gateway::{GatewayRuntimeConfig, GatewayRuntimePolicy};
use crate::runtime::capture::linux_tproxy::LinuxTproxyManager;
use crate::runtime::capture::route_manager::TunRouteManager;
use crate::runtime::control::events::RuntimeEventLog;
use crate::runtime::control::readiness::{ComponentCounts, RuntimePhase, RuntimeReadiness};
use crate::runtime::dns::{DnsConfig, DnsResolver, HijackServers};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::{self, GeoDb};
use crate::runtime::group::PolicyEngine;
use crate::runtime::group_test_tasks::GroupTestTaskManager;
use crate::runtime::listen::{ListenPlan, ListenerOverrides, ListenerSecurityConfig};
use crate::runtime::policy::{PolicyPathReport, PolicyTable};
use crate::runtime::provider::refresh::{
    ExternalProvider, ProviderRefreshPlan, ProviderRefreshState, RULESET_REFRESH_INTERVAL,
    find_external_provider, list_external_providers, retry_backoff, scheduled_delay,
};
use crate::runtime::router::Router;
use crate::runtime::state::{DeviceStore, FakeIpStore, GroupRuntimeStore, SelectionStore};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::throughput_tasks::ThroughputTaskManager;
use anyhow::{Context, Result, bail, ensure};
use arc_swap::{ArcSwap, ArcSwapOption};
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, RawQuery, Request, State};
use axum::http::Method;
use axum::http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router as AxumRouter};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::RequestBodyTimeoutLayer;
use tracing::{error, info, warn};

const POLICY_STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const POLICY_STATUS_CONCURRENCY: usize = 4;
const MAX_PROVIDER_REFRESH_TASKS: usize = 32;

fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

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
}

#[derive(Debug)]
pub(crate) struct SelectionWarning {
    source: &'static str,
    group: Option<String>,
    member: Option<String>,
    detail: String,
}

pub(crate) struct TransparentControl {
    routes: Option<Arc<StdMutex<TunRouteManager>>>,
    tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
    gateway_config: ArcSwapOption<GatewayRuntimeConfig>,
    reload_config: ReloadRuntimeConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupSettings {
    data_listeners: Vec<String>,
    mtproto_listener: Option<String>,
    port_forwarding: Vec<crate::profile::PortForwardingConfig>,
    control_tcp: Option<String>,
    control_auth: Option<blake3::Hash>,
    control_tls: Option<blake3::Hash>,
    control_dashboard: bool,
    wifi_http_auth: Option<blake3::Hash>,
}

impl StartupSettings {
    fn from_profile(
        plan: &ListenPlan,
        profile: &crate::profile::Profile,
        mtproto_port: Option<u16>,
    ) -> Result<Self> {
        let mut data_listeners: Vec<_> = plan
            .data_addrs()
            .into_iter()
            .map(|(address, kind)| format!("{kind}://{address}"))
            .collect();
        data_listeners.sort();
        let control_tcp = if plan.api_port.is_some() {
            Some(
                plan.api_addr()
                    .context("candidate control API listen address is invalid")?
                    .to_string(),
            )
        } else {
            None
        };
        let mtproto_listener =
            match crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
                profile,
                mtproto_port,
            )? {
                Some(config) => Some(config.listen_addr()?.to_string()),
                None => None,
            };
        let port_forwarding = crate::profile::parse_port_forwarding(profile)?;
        let control_tls = plan
            .api_addr()
            .filter(|_| plan.api_tls)
            .map(|address| crate::runtime::control::tls::control_tls_fingerprint(profile, address))
            .transpose()?;
        Ok(Self {
            data_listeners,
            mtproto_listener,
            port_forwarding,
            control_tcp,
            control_auth: plan
                .api_password
                .as_deref()
                .map(|password| blake3::hash(password.as_bytes())),
            control_tls,
            control_dashboard: plan.api_web_dashboard,
            wifi_http_auth: plan.wifi_http_auth.as_ref().map(|(username, password)| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(username.as_bytes());
                hasher.update(&[0]);
                hasher.update(password.as_bytes());
                hasher.finalize()
            }),
        })
    }
}

#[derive(Debug)]
pub(crate) struct ReloadRuntimeConfig {
    effective: crate::runtime::EffectiveConfigOptions,
    disable_skip_proxy: bool,
    transparent_hijack_port: Option<u16>,
    startup: StdMutex<StartupSettings>,
    candidate_listener_security: ListenerSecurityConfig,
    active_listener_security: ListenerSecurityConfig,
}

impl ReloadRuntimeConfig {
    pub(crate) fn new(
        plan: &ListenPlan,
        profile: &crate::profile::Profile,
        effective: crate::runtime::EffectiveConfigOptions,
        disable_skip_proxy: bool,
        transparent_hijack_port: Option<u16>,
    ) -> Result<Self> {
        let candidate_listener_security = ListenerSecurityConfig::new(
            ListenerOverrides {
                host: effective.listen.clone(),
                mixed_port: effective.mixed_port,
                http_port: effective.http_port,
                socks_port: effective.socks_port,
                api_port: effective.api_port,
                wifi_access: effective.wifi_access,
                wifi_http_port: effective.wifi_http_port,
            },
            effective.proxy_auth.is_some(),
        );
        let active_listener_security =
            ListenerSecurityConfig::for_active_plan(plan.clone(), effective.proxy_auth.is_some());
        Ok(Self {
            startup: StdMutex::new(StartupSettings::from_profile(
                plan,
                profile,
                effective.mtproto_port,
            )?),
            effective,
            disable_skip_proxy,
            transparent_hijack_port,
            candidate_listener_security,
            active_listener_security,
        })
    }

    fn candidate_startup(&self, profile: &crate::profile::Profile) -> Result<StartupSettings> {
        StartupSettings::from_profile(
            &self.candidate_listener_security.plan(profile),
            profile,
            self.effective.mtproto_port,
        )
    }

    fn apply_hot_listeners(&self, next: &StartupSettings) {
        let mut startup = self
            .startup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        startup.data_listeners = next.data_listeners.clone();
        startup.mtproto_listener = next.mtproto_listener.clone();
        startup.port_forwarding = next.port_forwarding.clone();
    }
}

impl TransparentControl {
    pub(crate) fn new(
        routes: Option<Arc<StdMutex<TunRouteManager>>>,
        tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
        gateway_config: Option<GatewayRuntimeConfig>,
        reload_config: ReloadRuntimeConfig,
    ) -> Self {
        Self {
            routes,
            tproxy,
            gateway_config: ArcSwapOption::from(gateway_config.map(Arc::new)),
            reload_config,
        }
    }

    fn gateway_config(&self) -> Option<Arc<GatewayRuntimeConfig>> {
        self.gateway_config.load_full()
    }
}

/// Handle shared by accept loops and control API.
pub struct ControlPlane {
    pub state: Arc<ArcSwap<RuntimeSnapshot>>,
    pub conn_log: Arc<ConnectionLog>,
    pub profile_path: PathBuf,
    active_profile: StdMutex<PathBuf>,
    directories: crate::runtime::RuntimeDirectories,
    stores: ArcSwap<RuntimeStores>,
    events: Arc<RuntimeEventLog>,
    group_tests: Arc<GroupTestTaskManager>,
    throughput_tests: Arc<ThroughputTaskManager>,
    started_at: Instant,
    started_at_unix: u64,
    provider_refresh_state: ProviderRefreshState,
    provider_refresh_notify: tokio::sync::Notify,
    provider_refresh_lock: tokio::sync::Mutex<()>,
    provider_refresh_tasks: StdMutex<BTreeMap<u64, crate::runtime::ControlProviderRefreshTask>>,
    provider_refresh_task_ids: AtomicU64,
    reload_lock: tokio::sync::Mutex<()>,
    outbound_lock: tokio::sync::Mutex<()>,
    selection_lock: tokio::sync::Mutex<()>,
    device_lock: tokio::sync::Mutex<()>,
    transparent: TransparentControl,
    readiness: Arc<RuntimeReadiness>,
    pub(crate) listeners: tokio::sync::Mutex<crate::runtime::live_listeners::LiveListenerSet>,
    log_filter: tracing_subscriber::reload::Handle<
        tracing_subscriber::EnvFilter,
        tracing_subscriber::Registry,
    >,
    profile_log_reload: bool,
    network_change_events: AtomicU64,
    last_network_change: StdMutex<Option<(u64, String)>>,
    script_control_plane: StdMutex<Option<Weak<ControlPlane>>>,
    managed_notify: tokio::sync::Notify,
}

#[derive(Clone)]
pub(crate) struct RuntimeStores {
    profile: PathBuf,
    selection: Arc<SelectionStore>,
    group_runtime: Arc<GroupRuntimeStore>,
    fake_ip: Arc<FakeIpStore>,
    device: Arc<DeviceStore>,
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

impl ControlPlane {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        conn_log: Arc<ConnectionLog>,
        directories: crate::runtime::RuntimeDirectories,
        stores: RuntimeStores,
        events: Arc<RuntimeEventLog>,
        transparent: TransparentControl,
        readiness: Arc<RuntimeReadiness>,
        listeners: crate::runtime::live_listeners::LiveListenerSet,
        log_filter: tracing_subscriber::reload::Handle<
            tracing_subscriber::EnvFilter,
            tracing_subscriber::Registry,
        >,
        profile_log_reload: bool,
    ) -> Self {
        let current = state.load();
        let provider_refresh = current.provider_refresh;
        let profile_path = current.profile_path.clone();
        drop(current);
        let group_tests = GroupTestTaskManager::new(
            Arc::clone(&events),
            100,
            crate::runtime::group::GROUP_TEST_MAX_ACTIVE_TASKS,
        );
        let throughput_tests = ThroughputTaskManager::new(Arc::clone(&events));
        let started_at = Instant::now();
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Self {
            state,
            conn_log,
            profile_path: profile_path.clone(),
            active_profile: StdMutex::new(profile_path),
            directories,
            stores: ArcSwap::from_pointee(stores),
            events,
            group_tests,
            throughput_tests,
            started_at,
            started_at_unix,
            provider_refresh_state: ProviderRefreshState::new(provider_refresh),
            provider_refresh_notify: tokio::sync::Notify::new(),
            provider_refresh_lock: tokio::sync::Mutex::new(()),
            provider_refresh_tasks: StdMutex::new(BTreeMap::new()),
            provider_refresh_task_ids: AtomicU64::new(0),
            reload_lock: tokio::sync::Mutex::new(()),
            outbound_lock: tokio::sync::Mutex::new(()),
            selection_lock: tokio::sync::Mutex::new(()),
            device_lock: tokio::sync::Mutex::new(()),
            transparent,
            readiness,
            listeners: tokio::sync::Mutex::new(listeners),
            log_filter,
            profile_log_reload,
            network_change_events: AtomicU64::new(0),
            last_network_change: StdMutex::new(None),
            script_control_plane: StdMutex::new(None),
            managed_notify: tokio::sync::Notify::new(),
        }
    }

    fn current_stores(&self) -> Arc<RuntimeStores> {
        self.stores.load_full()
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) async fn handle_network_change(&self, source: &str) {
        #[cfg(target_os = "macos")]
        let capture_refresh = match self.refresh_capture_network().await {
            Ok(refresh) => refresh,
            Err(error) => {
                warn!(error = %error, "macOS capture path refresh failed; retaining previous physical binding");
                None
            }
        };
        let snap = self.state.load_full();
        let dns_cache_entries_removed = snap.dns.invalidate_network_state().await;
        snap.engine.invalidate_network_state().await;
        snap.client_metadata.invalidate();
        let changed_at = unix_time_millis();
        let events_total = self.network_change_events.fetch_add(1, Ordering::Relaxed) + 1;
        *self
            .last_network_change
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((changed_at, source.to_string()));
        let event = serde_json::json!({
            "revision": snap.revision,
            "source": source,
            "events_total": events_total,
            "dns_cache_entries_removed": dns_cache_entries_removed,
        });
        #[cfg(target_os = "macos")]
        let event = {
            let mut event = event;
            if let Some(object) = event.as_object_mut() {
                object.insert(
                    "capture_interface".into(),
                    capture_refresh
                        .as_ref()
                        .map(|(_, next, _)| serde_json::Value::String(next.clone()))
                        .unwrap_or(serde_json::Value::Null),
                );
                object.insert(
                    "capture_interface_changed".into(),
                    serde_json::Value::Bool(
                        capture_refresh
                            .as_ref()
                            .is_some_and(|(_, _, changed)| *changed),
                    ),
                );
            }
            event
        };
        self.events.publish("network.changed", event);
        let scripts = Arc::clone(&snap.scripts);
        tokio::spawn(async move {
            scripts
                .fire_event("network-changed", serde_json::json!({}))
                .await;
        });
        info!(
            source,
            events_total, dns_cache_entries_removed, "network change invalidated runtime state"
        );
    }

    #[cfg(target_os = "macos")]
    async fn refresh_capture_network(&self) -> Result<Option<(String, String, bool)>> {
        let Some(routes) = &self.transparent.routes else {
            return Ok(None);
        };
        let next_name = crate::runtime::network::default_route_interface()
            .context("detect physical interface after macOS network change")?;
        let next_binding = crate::runtime::outbound::InterfaceBinding::new(&next_name, false, true)
            .context("configure macOS TUN outbound interface binding")?;

        let _reload_guard = self.reload_lock.lock().await;
        let _device_guard = self.device_lock.lock().await;
        let current_config = self
            .transparent
            .gateway_config()
            .context("macOS TUN network refresh lost its gateway config")?;
        let previous_binding = current_config
            .outbound_interface()
            .context("macOS TUN network refresh lost its physical binding")?;
        let previous_name = previous_binding.name().to_string();
        let current = self.state.load_full();
        let gateway = current
            .gateway
            .as_ref()
            .context("macOS TUN network refresh lost its gateway policy")?;
        routes
            .lock()
            .map_err(|_| anyhow::anyhow!("TUN route manager lock is poisoned"))?
            .rebind(&current.profile, gateway.plan(), &next_name)
            .context("rebind macOS TUN route plan")?;

        current.engine.update_capture_interface(Some(next_binding));
        self.transparent.gateway_config.store(Some(Arc::new(
            current_config
                .as_ref()
                .clone()
                .with_outbound_interface(Some(next_binding)),
        )));
        let changed = previous_binding != next_binding;
        if changed {
            info!(
                previous_interface = %previous_name,
                interface = %next_name,
                "macOS TUN physical path rebound"
            );
        }
        Ok(Some((previous_name, next_name, changed)))
    }

    pub(crate) fn network_change_status(&self) -> crate::runtime::ControlNetworkChange {
        let last = self
            .last_network_change
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        crate::runtime::ControlNetworkChange {
            supported: cfg!(any(target_os = "linux", target_os = "macos")),
            events_total: self.network_change_events.load(Ordering::Relaxed),
            last_changed_unix_ms: last.as_ref().map(|(changed_at, _)| *changed_at),
            last_source: last.map(|(_, source)| source),
        }
    }

    pub(crate) async fn flush_group_runtime_state(&self) -> Result<()> {
        let snapshot = self.state.load_full();
        let stores = self.current_stores();
        stores
            .group_runtime
            .replace(snapshot.engine.group_runtime_state().await)
            .await
    }

    pub(crate) async fn flush_fake_ip_state(&self) -> Result<()> {
        self.current_stores().fake_ip.flush().await
    }

    pub fn readiness(&self) -> crate::runtime::ControlReadiness {
        let snap = self.state.load_full();
        let runtime = self.readiness.snapshot();
        let provider = self.provider_refresh_status();
        readiness_report(snap.revision, runtime, &provider)
    }

    /// Active explicit proxy and TCP forwarding listeners for `/status`.
    pub fn listeners(&self) -> Vec<crate::runtime::ControlListener> {
        let snap = self.state.load();
        let plan = self
            .transparent
            .reload_config
            .candidate_listener_security
            .plan(&snap.profile);
        let mut listeners: Vec<_> = plan
            .data_addrs()
            .into_iter()
            .map(|(address, kind)| crate::runtime::ControlListener {
                kind: kind.into(),
                address: address.to_string(),
            })
            .collect();
        listeners.extend(snap.port_forwarding.iter().map(|config| {
            crate::runtime::ControlListener {
                kind: "port-forward".into(),
                address: config.listen.to_string(),
            }
        }));
        listeners
    }

    pub fn devices(&self) -> crate::runtime::ControlDevices {
        let snapshot = self.state.load_full();
        crate::runtime::ControlDevices {
            schema_version: crate::runtime::CONTROL_DEVICE_SCHEMA_VERSION,
            ok: true,
            revision: snapshot.revision,
            devices: snapshot
                .devices
                .records()
                .into_iter()
                .map(|device| crate::runtime::ControlDevice {
                    mac_address: device.mac_address,
                    name: device.name,
                    source: device.source.into(),
                })
                .collect(),
        }
    }

    pub async fn set_device(
        &self,
        mac_address: &str,
        name: &str,
    ) -> Result<crate::runtime::ControlDevices> {
        let _device_guard = self.device_lock.lock().await;
        let mac_address = crate::profile::normalize_mac_address(mac_address)
            .context("invalid device MAC address")?;
        crate::profile::validate_device_name(name)?;
        let snapshot = self.state.load_full();
        let stores = self.current_stores();
        let mut overrides = stores.device.snapshot().await;
        overrides.insert(mac_address.clone(), name.to_string());
        snapshot.devices.validate_overrides(&overrides)?;
        stores.device.replace(overrides.clone()).await?;
        snapshot.devices.replace_overrides(&overrides)?;
        self.events.publish(
            "device.override-changed",
            serde_json::json!({
                "revision": snapshot.revision,
                "mac_address": mac_address,
                "name": name,
                "action": "set",
            }),
        );
        drop(snapshot);
        Ok(self.devices())
    }

    pub async fn clear_device(&self, mac_address: &str) -> Result<crate::runtime::ControlDevices> {
        let _device_guard = self.device_lock.lock().await;
        let mac_address = crate::profile::normalize_mac_address(mac_address)
            .context("invalid device MAC address")?;
        let snapshot = self.state.load_full();
        let stores = self.current_stores();
        let mut overrides = stores.device.snapshot().await;
        overrides.remove(&mac_address);
        snapshot.devices.validate_overrides(&overrides)?;
        stores.device.replace(overrides.clone()).await?;
        snapshot.devices.replace_overrides(&overrides)?;
        self.events.publish(
            "device.override-changed",
            serde_json::json!({
                "revision": snapshot.revision,
                "mac_address": mac_address,
                "action": "clear",
            }),
        );
        drop(snapshot);
        Ok(self.devices())
    }

    pub async fn start_group_test(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<crate::runtime::ControlGroupTestTask> {
        let snap = self.state.load_full();
        self.group_tests
            .start(
                Arc::clone(&snap.engine),
                Arc::clone(&snap.dns),
                snap.revision,
                group,
                member,
            )
            .await
    }

    pub fn group_test_task(&self, id: u64) -> Option<crate::runtime::ControlGroupTestTask> {
        self.group_tests.get(id)
    }

    pub fn group_test_tasks(&self, limit: usize) -> crate::runtime::ControlGroupTestTasks {
        self.group_tests.list(limit)
    }

    pub fn cancel_group_test(&self, id: u64) -> Option<crate::runtime::ControlGroupTestTask> {
        self.group_tests.cancel(id)
    }

    pub fn start_throughput_test(
        &self,
        request: crate::runtime::ControlThroughputTestRequest,
    ) -> Result<crate::runtime::ControlThroughputTestTask> {
        let snapshot = self.state.load_full();
        self.throughput_tests.start(
            Arc::clone(&snapshot.engine),
            Arc::clone(&snapshot.dns),
            snapshot.revision,
            &snapshot.testing,
            request,
        )
    }

    pub fn throughput_test(&self, id: u64) -> Option<crate::runtime::ControlThroughputTestTask> {
        self.throughput_tests.get(id)
    }

    pub fn throughput_tests(&self, limit: usize) -> crate::runtime::ControlThroughputTestTasks {
        self.throughput_tests.list(limit)
    }

    pub fn cancel_throughput_test(
        &self,
        id: u64,
    ) -> Option<crate::runtime::ControlThroughputTestTask> {
        self.throughput_tests.cancel(id)
    }

    pub async fn metrics(&self) -> crate::runtime::ControlMetrics {
        let snap = self.state.load_full();
        let connections = self.conn_log.metrics().await;
        let runtime_metrics = self.conn_log.runtime_metrics();
        runtime_metrics.sample_traffic_rate(std::time::Instant::now(), unix_time_millis());
        let traffic = runtime_metrics.traffic_snapshot();
        let latency = runtime_metrics.latency_snapshot();
        let smart_tcp_retransmissions = runtime_metrics.smart_tcp_retransmission_snapshot();
        let dns = snap.dns.metrics().await;
        let (event_sequence, retained_events) = self.events.metrics();
        let group_tests = self.group_tests.metrics();
        crate::runtime::ControlMetrics {
            schema_version: crate::runtime::CONTROL_METRICS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            started_at_unix: self.started_at_unix,
            uptime_seconds: self.started_at.elapsed().as_secs(),
            connections: crate::runtime::ControlConnectionMetrics {
                live: connections.live,
                started_total: connections.started_total,
                finished_total: connections.finished_total,
                succeeded_total: connections.succeeded_total,
                failed_total: connections.failed_total,
                idle_timeouts_total: connections.idle_timeouts_total,
                kill_requests_total: connections.kill_requests_total,
            },
            traffic: crate::runtime::ControlTrafficMetrics {
                upload_bytes_total: traffic.upload_bytes_total,
                download_bytes_total: traffic.download_bytes_total,
                active_upload_bytes: connections.active_upload_bytes,
                active_download_bytes: connections.active_download_bytes,
                upload_bytes_per_second: traffic.upload_bytes_per_second,
                download_bytes_per_second: traffic.download_bytes_per_second,
                sampled_at_unix_ms: traffic.sampled_at_unix_ms,
            },
            latency: crate::runtime::ControlLatencyMetrics {
                outbound_connect: control_latency_histogram(latency.outbound_connect),
                first_remote_byte: control_latency_histogram(latency.first_remote_byte),
                group_probe: control_latency_histogram(latency.group_probe),
            },
            smart_tcp_retransmissions: crate::runtime::ControlSmartTcpRetransmissionMetrics {
                samples_total: smart_tcp_retransmissions.samples_total,
                retransmitted_segments_total: smart_tcp_retransmissions
                    .retransmitted_segments_total,
                segments_out_total: smart_tcp_retransmissions.segments_out_total,
                unsupported_platform_total: smart_tcp_retransmissions.unsupported_platform_total,
                unsupported_transport_total: smart_tcp_retransmissions.unsupported_transport_total,
                sampling_errors_total: smart_tcp_retransmissions.sampling_errors_total,
            },
            dns: crate::runtime::ControlDnsMetrics {
                cache_entries: dns.cache_entries,
                stale_cache_entries: dns.stale_cache_entries,
                refreshing_entries: dns.refreshing_entries,
                refresh_successes_total: dns.refresh_successes_total,
                refresh_failures_total: dns.refresh_failures_total,
                fake_ip_entries: dns.fake_ip_entries,
                real_ip_mappings: dns.real_ip_mappings,
            },
            events: crate::runtime::ControlEventMetrics {
                sequence: event_sequence,
                retained: retained_events,
            },
            group_tests: crate::runtime::ControlGroupTestTaskMetrics {
                queued: group_tests.queued,
                running: group_tests.running,
                completed: group_tests.completed,
                cancelled: group_tests.cancelled,
                failed: group_tests.failed,
            },
            provider_refresh: self.provider_refresh_status(),
            session_pools: crate::runtime::outbound::pool_metrics::snapshots()
                .into_iter()
                .map(|pool| crate::runtime::ControlSessionPoolMetrics {
                    name: pool.name.to_string(),
                    max_keys: pool.max_keys,
                    max_sessions_per_key: pool.max_sessions_per_key,
                    keys: pool.keys,
                    sessions: pool.sessions,
                    active: pool.active,
                    reuses_total: pool.reuses_total,
                    misses_total: pool.misses_total,
                    created_total: pool.created_total,
                    rebuilds_total: pool.rebuilds_total,
                    evictions_total: pool.evictions_total,
                    failures_total: pool.failures_total,
                    last_failure: pool.last_failure.map(str::to_string),
                })
                .collect(),
        }
    }

    pub fn current(&self) -> arc_swap::Guard<Arc<RuntimeSnapshot>> {
        self.state.load()
    }

    pub(crate) fn attach_current_scripts(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        *self
            .script_control_plane
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(weak.clone());
        let snap = self.current();
        bind_script_runtime(&snap, &self.events, Some(weak));
    }

    fn active_profile_path(&self) -> PathBuf {
        self.active_profile
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn script_control_plane(&self) -> Option<Weak<ControlPlane>> {
        self.script_control_plane
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub(crate) async fn evaluate_http_api_script(&self, body: &Value) -> Result<Value> {
        if let Some(source) = body.get("script_text").and_then(Value::as_str) {
            let mock_type = body.get("mock_type").and_then(Value::as_str).unwrap_or("");
            let timeout = body.get("timeout").and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_f64().map(|seconds| seconds as u64))
                    .map(std::time::Duration::from_secs)
            });
            return match self
                .current()
                .scripts
                .evaluate_text(source, mock_type, timeout)
                .await
            {
                Ok(output) => Ok(serde_json::json!({
                    "ok": true,
                    "result": output.value,
                })),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            };
        }
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return Ok(control_error_value("script_text is required"));
        };
        let trigger = body
            .get("trigger")
            .and_then(Value::as_str)
            .unwrap_or("http-api");
        match self
            .current()
            .scripts
            .run_named(
                name,
                Some(trigger),
                crate::runtime::script::ScriptInput::default(),
            )
            .await
        {
            Ok(output) => Ok(serde_json::json!({
                "ok": true,
                "name": name,
                "result": output.value,
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(crate) async fn evaluate_cron_script_by_name(&self, body: &Value) -> Result<Value> {
        let Some(name) = body
            .get("script_name")
            .or_else(|| body.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            return Ok(control_error_value("script_name is required"));
        };
        let snap = self.current();
        let Some(script) = snap.scripts.find(name) else {
            return Ok(control_error_value(format!(
                "script `{name}` is not defined"
            )));
        };
        if script.kind != crate::runtime::script::ScriptKind::Cron {
            return Ok(control_error_value(format!(
                "script `{name}` is not a cron script"
            )));
        }
        match snap
            .scripts
            .run_named(
                name,
                Some("http-api"),
                crate::runtime::script::ScriptInput::default(),
            )
            .await
        {
            Ok(output) => Ok(serde_json::json!({
                "ok": true,
                "name": name,
                "result": output.value,
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub fn outbound(&self) -> crate::runtime::ControlOutbound {
        let snapshot = self.state.load();
        let (mode, global_policy) = snapshot.router.outbound_mode();
        crate::runtime::ControlOutbound {
            schema_version: crate::runtime::CONTROL_OUTBOUND_SCHEMA_VERSION,
            ok: true,
            mode,
            global_policy,
        }
    }

    pub(crate) async fn call_surge_http_api(
        &self,
        method: &str,
        path: &str,
        body: Value,
    ) -> Result<Value> {
        let encoded_body = serde_json::to_vec(&body).context("encode $httpAPI body")?;
        if encoded_body.len() > MAX_CONTROL_BODY_BYTES {
            bail!("$httpAPI body exceeds {MAX_CONTROL_BODY_BYTES} bytes");
        }
        let method = method.trim().to_ascii_uppercase();
        let (route, query) = split_http_api_path(path);
        let route = normalize_surge_http_api_route(route);
        let query = parse_http_api_query(query);
        match (method.as_str(), route) {
            ("GET", "/features/mitm") => self.spike_feature_value("mitm"),
            ("GET", "/features/capture") => self.spike_feature_value("capture"),
            ("GET", "/features/rewrite") => self.spike_feature_value("rewrite"),
            ("GET", "/features/scripting") => self.spike_feature_value("scripting"),
            ("GET", "/features/system_proxy") => self.spike_feature_value("system_proxy"),
            ("GET", "/features/enhanced_mode") => self.spike_feature_value("enhanced_mode"),
            ("POST", route) if route.starts_with("/features/") => {
                let name = route.trim_start_matches("/features/");
                let Some(requested) = body.get("enabled").and_then(Value::as_bool) else {
                    return Ok(control_error_value("enabled must be a boolean"));
                };
                let Some(enabled) = self.spike_feature_enabled(name) else {
                    bail!("unsupported $httpAPI route POST {route}");
                };
                if requested != enabled {
                    return Ok(control_error_value(format!(
                        "feature `{name}` cannot be toggled through the /spike API"
                    )));
                }
                Ok(serde_json::json!({ "enabled": enabled }))
            }
            ("GET", "/outbound") => Ok(serde_json::json!({
                "mode": spike_outbound_mode(self.outbound().mode)
            })),
            ("POST", "/outbound") => {
                let Some(mode) = body
                    .get("mode")
                    .and_then(Value::as_str)
                    .and_then(parse_spike_outbound_mode)
                else {
                    return Ok(control_error_value("mode must be direct, proxy, or rule"));
                };
                let policy = body
                    .get("policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                match self
                    .set_outbound(crate::runtime::ControlOutboundRequest { mode, policy })
                    .await
                {
                    Ok(outbound) => Ok(serde_json::json!({
                        "mode": spike_outbound_mode(outbound.mode)
                    })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/outbound/global") => Ok(serde_json::json!({
                "policy": self.outbound().global_policy
            })),
            ("POST", "/outbound/global") => {
                let Some(policy) = body
                    .get("policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    return Ok(control_error_value("policy is required"));
                };
                match self
                    .set_outbound(crate::runtime::ControlOutboundRequest {
                        mode: crate::runtime::router::OutboundMode::Global,
                        policy: Some(policy),
                    })
                    .await
                {
                    Ok(outbound) => Ok(serde_json::json!({ "policy": outbound.global_policy })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/policies") => {
                let policies = self.list_policies().await;
                let names = policies
                    .policies
                    .iter()
                    .map(|policy| policy.name.clone())
                    .collect::<Vec<_>>();
                Ok(serde_json::json!({ "policies": names, "details": policies.policies }))
            }
            ("GET", "/policies/detail") => {
                let Some(policy_name) = http_api_param(&body, &query, "policy_name") else {
                    return Ok(control_error_value("policy_name is required"));
                };
                Ok(self.surge_policy_detail(&policy_name).await)
            }
            ("POST", "/policies/test") => self.test_policies_http_api(&body).await,
            ("GET", "/policy_groups") => {
                let groups = self.list_groups().await;
                let policy_groups = groups
                    .groups
                    .into_iter()
                    .map(|group| {
                        serde_json::json!({
                            "name": group.name,
                            "type": group.kind,
                            "policies": group.members,
                            "policy": group.selected,
                            "hidden": group.hidden,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(serde_json::json!({ "policy_groups": policy_groups }))
            }
            ("GET", "/policy_groups/test_results") => {
                Ok(self.surge_policy_group_test_results().await)
            }
            ("GET", "/policy_groups/select") => {
                let Some(group_name) = http_api_param(&body, &query, "group_name") else {
                    return Ok(control_error_value("group_name is required"));
                };
                let Some(selected) = self.selected_group_member(&group_name).await else {
                    return Ok(control_error_value(format!(
                        "group `{group_name}` was not found"
                    )));
                };
                Ok(serde_json::json!({ "policy": selected }))
            }
            ("POST", "/policy_groups/select") => {
                let group = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                let policy = body.get("policy").and_then(Value::as_str).unwrap_or("");
                if group.is_empty() || policy.is_empty() {
                    return Ok(control_error_value("group_name and policy are required"));
                }
                match self.select_group(group, policy).await {
                    Ok(selection) => Ok(serde_json::json!({ "policy": selection.member })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("POST", "/policy_groups/test") => {
                let group = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                if group.is_empty() {
                    return Ok(control_error_value("group_name is required"));
                }
                Ok(self.surge_policy_group_test(group).await)
            }
            ("GET", "/requests/recent") => Ok(self.surge_requests(false).await),
            ("GET", "/requests/active") => Ok(self.surge_requests(true).await),
            ("POST", "/requests/kill") => {
                let Some(id) = body.get("id").and_then(Value::as_u64) else {
                    return Ok(control_error_value("id is required"));
                };
                Ok(self.surge_request_kill(id).await)
            }
            ("GET", "/profiles/current") => self.surge_current_profile(&query),
            ("GET", "/profiles") => Ok(self.surge_profile_list()),
            ("POST", "/profiles/switch") => self.surge_profile_switch(&body).await,
            ("POST", "/profiles/check") => Ok(self.surge_profile_check(&body)),
            ("POST", "/profiles/reload") => match self.reload().await {
                Ok(reload) => Ok(serde_json::to_value(reload)
                    .unwrap_or_else(|_| control_error_value("failed to encode reload response"))),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            },
            ("POST", "/dns/flush") => match self.flush_dns().await {
                Ok(flushed) => Ok(serde_json::to_value(flushed).unwrap_or_else(|_| {
                    control_error_value("failed to encode DNS flush response")
                })),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            },
            ("GET", "/dns") => Ok(self.surge_dns_cache().await),
            ("POST", "/test/dns_delay") => Ok(self.surge_dns_delay().await),
            ("GET", "/modules") => Ok(self.surge_modules()),
            ("POST", "/modules") => self.surge_modules_update(&body).await,
            ("GET", "/scripting") => {
                let snap = self.current();
                let scripts: Vec<_> = snap
                    .scripts
                    .definitions()
                    .iter()
                    .map(|script| {
                        serde_json::json!({
                            "name": script.name,
                            "type": script.kind.as_str(),
                            "timeout_ms": script.timeout.as_millis(),
                            "cronexp": script.cronexp,
                            "event_name": script.event_name,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "ok": true,
                    "revision": snap.revision,
                    "scripts": scripts,
                }))
            }
            ("POST", "/scripting/evaluate") => self.evaluate_http_api_script(&body).await,
            ("POST", "/scripting/cron/evaluate") => self.evaluate_cron_script_by_name(&body).await,
            ("GET", "/devices") | ("POST", "/devices") | ("GET", "/resources/devices-icon") => {
                Ok(surge_unsupported_value(
                    "device management is macOS product-surface behavior and is not mapped for the Linux headless runtime",
                ))
            }
            ("POST", "/stop") => Ok(surge_unsupported_value(
                "remote engine shutdown is not exposed by the compatibility API; stop Spike via its supervisor or process signal",
            )),
            ("GET", "/events") => Ok(self.surge_events(&query)),
            ("GET", "/rules") => Ok(self.surge_rules()),
            ("GET", "/traffic") => Ok(self.surge_traffic().await),
            ("POST", "/log/level") => {
                let Some(level) = body.get("level").and_then(Value::as_str) else {
                    return Ok(control_error_value("level is required"));
                };
                Ok(self.surge_log_level(level))
            }
            ("GET", "/mitm/ca") => Ok(surge_unsupported_value(
                "MITM CA download is not exposed by the compatibility API yet",
            )),
            _ => bail!("unsupported $httpAPI route {method} {route}"),
        }
    }

    fn spike_feature_enabled(&self, name: &str) -> Option<bool> {
        let snap = self.current();
        match name {
            "mitm" => Some(snap.http_inspect.mitm.is_some()),
            "rewrite" => Some(
                !snap.http_inspect.rewrite.url.is_empty()
                    || !snap.http_inspect.rewrite.headers.is_empty()
                    || !snap.http_inspect.body.is_empty()
                    || !snap.http_inspect.map_local.is_empty(),
            ),
            "scripting" => Some(!snap.scripts.definitions().is_empty()),
            "capture" => self
                .readiness()
                .checks
                .iter()
                .find(|check| check.name == "capture")
                .and_then(|check| check.expected)
                .map(|expected| expected > 0),
            "system_proxy" | "enhanced_mode" => Some(false),
            _ => None,
        }
    }

    fn spike_feature_value(&self, name: &str) -> Result<Value> {
        let Some(enabled) = self.spike_feature_enabled(name) else {
            bail!("unsupported $httpAPI feature `{name}`");
        };
        Ok(serde_json::json!({ "enabled": enabled }))
    }

    async fn surge_policy_detail(&self, policy_name: &str) -> Value {
        let policies = self.list_policies().await;
        match policies
            .policies
            .into_iter()
            .find(|policy| policy.name == policy_name)
        {
            Some(policy) => serde_json::json!({ "policy": policy }),
            None => control_error_value(format!("policy `{policy_name}` was not found")),
        }
    }

    async fn surge_policy_group_test_results(&self) -> Value {
        let groups = self.list_groups().await;
        let mut results = serde_json::Map::new();
        for group in groups.groups {
            let mut members = serde_json::Map::new();
            for member in group.member_info {
                if member.last_test_ok.is_some()
                    || member.last_test_ms.is_some()
                    || member.last_udp_test_ok.is_some()
                    || member.last_udp_test_ms.is_some()
                {
                    members.insert(
                        member.name,
                        serde_json::json!({
                            "delay": member.last_test_ms,
                            "ok": member.last_test_ok,
                            "udp_delay": member.last_udp_test_ms,
                            "udp_ok": member.last_udp_test_ok,
                            "updated_at": member.last_test_at_unix_ms,
                            "udp_updated_at": member.last_udp_test_at_unix_ms,
                        }),
                    );
                }
            }
            results.insert(group.name, Value::Object(members));
        }
        serde_json::json!({ "results": results })
    }

    async fn surge_policy_group_test(&self, group: &str) -> Value {
        match self.test_group(group, None).await {
            Ok(test) => {
                let available = test
                    .results
                    .iter()
                    .filter(|result| result.ok)
                    .map(|result| result.member.clone())
                    .collect::<Vec<_>>();
                serde_json::json!({ "available": available, "results": test.results })
            }
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    async fn surge_requests(&self, active: bool) -> Value {
        let (_sequence, live, recent) = self.conn_log.snapshot().await;
        if active {
            serde_json::json!({ "requests": live })
        } else {
            serde_json::json!({ "requests": recent })
        }
    }

    async fn surge_request_kill(&self, id: u64) -> Value {
        match self.conn_log.kill(id).await {
            crate::runtime::stats::KillConnectionStatus::Requested
            | crate::runtime::stats::KillConnectionStatus::AlreadyRequested => {
                serde_json::json!({ "ok": true, "id": id })
            }
            crate::runtime::stats::KillConnectionStatus::NotFound => {
                control_error_value(format!("request {id} is not active"))
            }
        }
    }

    fn surge_events(&self, query: &BTreeMap<String, String>) -> Value {
        let after = query
            .get("after")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let limit = query
            .get("limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_CONTROL_EVENT_LIMIT)
            .clamp(1, MAX_CONTROL_EVENT_LIMIT);
        let snapshot = self.events.snapshot(after, limit, None);
        serde_json::json!({
            "sequence": snapshot.sequence,
            "events": snapshot.events,
        })
    }

    fn surge_rules(&self) -> Value {
        let snap = self.current();
        let mut rules = Vec::new();
        for section in snap.profile.sections_named("Rule") {
            for entry in &section.entries {
                if let crate::profile::Entry::List {
                    value, line, file, ..
                } = entry
                {
                    rules.push(serde_json::json!({
                        "line": line,
                        "file": file.as_ref().map(|path| path.display().to_string()),
                        "rule": Self::redact_control_rule(value),
                    }));
                }
            }
        }
        serde_json::json!({
            "rules": rules,
            "rule_count": snap.router.rule_count(),
        })
    }

    fn redact_control_rule(value: &str) -> String {
        let Ok(fields) = crate::profile::split_rule_csv(value) else {
            return "<invalid-rule>".to_string();
        };
        fields
            .into_iter()
            .map(|field| {
                let (unquoted, quote) = match field.as_bytes() {
                    [b'"', .., b'"'] if field.len() >= 2 => (&field[1..field.len() - 1], Some('"')),
                    [b'\'', .., b'\''] if field.len() >= 2 => {
                        (&field[1..field.len() - 1], Some('\''))
                    }
                    _ => (field, None),
                };
                let (prefix, candidate) = unquoted
                    .split_once('=')
                    .filter(|(_, value)| {
                        crate::runtime::provider::remote_cache::looks_like_url(value)
                    })
                    .map_or((None, unquoted), |(key, value)| (Some(key), value));
                if !crate::runtime::provider::remote_cache::looks_like_url(candidate) {
                    return field.to_string();
                }
                let redacted = crate::runtime::provider::remote_cache::redact_remote_url(candidate);
                let redacted = prefix.map_or(redacted.clone(), |key| format!("{key}={redacted}"));
                quote.map_or(redacted.clone(), |quote| {
                    format!("{quote}{redacted}{quote}")
                })
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    async fn surge_traffic(&self) -> Value {
        let metrics = self.metrics().await;
        serde_json::json!({
            "upload": metrics.traffic.upload_bytes_total,
            "download": metrics.traffic.download_bytes_total,
            "uploadTotal": metrics.traffic.upload_bytes_total,
            "downloadTotal": metrics.traffic.download_bytes_total,
            "uploadSpeed": metrics.traffic.upload_bytes_per_second,
            "downloadSpeed": metrics.traffic.download_bytes_per_second,
            "activeUpload": metrics.traffic.active_upload_bytes,
            "activeDownload": metrics.traffic.active_download_bytes,
        })
    }

    fn surge_log_level(&self, level: &str) -> Value {
        let Some(level) = crate::runtime::general::LogLevel::parse(level) else {
            return control_error_value("level must be verbose, info, notify, or warning");
        };
        match self
            .log_filter
            .reload(tracing_subscriber::EnvFilter::new(level.env_filter()))
        {
            Ok(()) => serde_json::json!({ "ok": true, "level": level.env_filter() }),
            Err(error) => control_error_value(format!("failed to update log level: {error}")),
        }
    }

    pub async fn set_outbound(
        &self,
        request: crate::runtime::ControlOutboundRequest,
    ) -> Result<crate::runtime::ControlOutbound> {
        let _outbound_guard = self.outbound_lock.lock().await;
        let snapshot = self.state.load();
        let (_, remembered_policy) = snapshot.router.outbound_mode();
        let global_policy = match request.mode {
            crate::runtime::router::OutboundMode::Global => {
                let requested = request.policy.or(remembered_policy).context(
                    "global outbound mode requires `policy` until a global policy has been selected",
                )?;
                let canonical = snapshot
                    .engine
                    .table()
                    .canonical_policy_name(requested.trim())
                    .with_context(|| format!("unknown global outbound policy `{requested}`"))?;
                Some(canonical)
            }
            crate::runtime::router::OutboundMode::Direct
            | crate::runtime::router::OutboundMode::Rule => remembered_policy,
        };
        snapshot
            .router
            .set_outbound_mode(request.mode, global_policy.clone());
        let response = crate::runtime::ControlOutbound {
            schema_version: crate::runtime::CONTROL_OUTBOUND_SCHEMA_VERSION,
            ok: true,
            mode: request.mode,
            global_policy,
        };
        self.events.publish("outbound.changed", &response);
        Ok(response)
    }

    pub async fn reload(&self) -> Result<crate::runtime::ControlReload> {
        match self.reload_snapshot(false, false, false).await {
            Ok(reload) => {
                self.provider_refresh_notify.notify_one();
                self.events.publish("runtime.reloaded", &reload);
                Ok(reload)
            }
            Err(error) => {
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": format!("{error:#}") }),
                );
                Err(error)
            }
        }
    }

    pub async fn preview_reload(&self) -> crate::runtime::ControlReloadPreview {
        let _reload_guard = self.reload_lock.lock().await;
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let Some(revision) = current.revision.checked_add(1) else {
            return invalid_reload_preview(current.revision, "revision_exhausted");
        };
        let runtime_metrics = self.conn_log.runtime_metrics();
        let profile_path = self.active_profile_path();
        let stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &stores.selection,
            &stores.group_runtime,
            &stores.fake_ip,
            &stores.device,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: true,
                force_provider_refresh: false,
                policy_path_cache_only: true,
                remote_cache_only: false,
                remote_cache_writes: false,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: Some(&current.geoip),
                installed_modules_dir: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await;
        let candidate = match candidate {
            Ok(candidate) => candidate,
            Err(_) => return invalid_reload_preview(current.revision, "invalid_candidate"),
        };
        let changes = match reload_changes(&current, &candidate, &self.transparent.reload_config) {
            Ok(changes) => changes,
            Err(_) => return invalid_reload_preview(current.revision, "invalid_candidate"),
        };
        crate::runtime::ControlReloadPreview {
            schema_version: crate::runtime::CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION,
            ok: true,
            classification: changes.classification(),
            current_revision: current.revision,
            candidate_revision: Some(candidate.revision),
            hot_applied: changes.hot_applied,
            restart_required: changes.restart_required,
            errors: Vec::new(),
        }
    }

    pub(crate) fn list_providers(&self) -> crate::runtime::ControlProviders {
        let snap = self.current();
        let base_dir = self.profile_path.parent().unwrap_or_else(|| Path::new("."));
        let refreshing = self.provider_refresh_status().refreshing;
        let providers = list_external_providers(
            &snap.profile,
            snap.engine.table(),
            &self.directories.cache_dir,
            base_dir,
        )
        .into_iter()
        .map(|provider| control_provider_from_external(provider, refreshing))
        .collect();
        crate::runtime::ControlProviders {
            schema_version: crate::runtime::CONTROL_PROVIDERS_SCHEMA_VERSION,
            ok: true,
            refreshing,
            providers,
        }
    }

    pub(crate) fn start_provider_refresh_task(
        self: &Arc<Self>,
        provider_id: Option<String>,
    ) -> std::result::Result<crate::runtime::ControlProviderRefreshTask, ProviderRefreshRequestError>
    {
        if self.provider_refresh_status().refreshing {
            return Err(ProviderRefreshRequestError::Busy);
        }
        let snap = self.current();
        let base_dir = self.profile_path.parent().unwrap_or_else(|| Path::new("."));
        let inventory = list_external_providers(
            &snap.profile,
            snap.engine.table(),
            &self.directories.cache_dir,
            base_dir,
        );
        if inventory.is_empty() {
            return Err(ProviderRefreshRequestError::Disabled);
        }
        if provider_id
            .as_deref()
            .is_some_and(|id| find_external_provider(&inventory, id).is_none())
        {
            return Err(ProviderRefreshRequestError::NotFound);
        }

        let id = self
            .provider_refresh_task_ids
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let task = crate::runtime::ControlProviderRefreshTask {
            schema_version: crate::runtime::CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,
            id,
            status: crate::runtime::ControlProviderRefreshTaskStatus::Running,
            provider_id: provider_id.clone(),
            started_at_unix_ms: unix_time_millis(),
            completed_at_unix_ms: None,
            revision: None,
            error: None,
            provider_results: inventory
                .iter()
                .map(|provider| crate::runtime::ControlProviderRefreshItem {
                    provider_id: provider.id.clone(),
                    status: crate::runtime::ControlProviderRefreshItemStatus::Pending,
                    error: None,
                })
                .collect(),
        };
        {
            let mut tasks = self
                .provider_refresh_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if tasks.values().any(|task| {
                task.status == crate::runtime::ControlProviderRefreshTaskStatus::Running
            }) {
                return Err(ProviderRefreshRequestError::Busy);
            }
            while tasks.len() >= MAX_PROVIDER_REFRESH_TASKS {
                let Some(oldest) = tasks.keys().next().copied() else {
                    break;
                };
                tasks.remove(&oldest);
            }
            tasks.insert(id, task.clone());
        }

        let plane = Arc::clone(self);
        tokio::spawn(async move {
            let result = plane
                .force_refresh_providers_request(provider_id.as_deref())
                .await;
            plane.finish_provider_refresh_task(id, result, &inventory);
        });
        Ok(task)
    }

    pub(crate) fn provider_refresh_task(
        &self,
        id: u64,
    ) -> Option<crate::runtime::ControlProviderRefreshTask> {
        self.provider_refresh_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    }

    fn finish_provider_refresh_task(
        &self,
        id: u64,
        result: std::result::Result<
            crate::runtime::ControlProviderRefreshResult,
            ProviderRefreshRequestError,
        >,
        before: &[ExternalProvider],
    ) {
        let mut tasks = self
            .provider_refresh_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(task) = tasks.get_mut(&id) else {
            return;
        };
        task.completed_at_unix_ms = Some(unix_time_millis());
        let error = result.as_ref().err().map(bounded_provider_refresh_error);
        let after = self.list_providers().providers;
        task.provider_results = provider_refresh_results(
            before,
            &after,
            task.provider_id.as_deref(),
            result.is_ok(),
            error.as_deref(),
        );
        match result {
            Ok(refreshed) => {
                task.status = crate::runtime::ControlProviderRefreshTaskStatus::Succeeded;
                task.revision = Some(refreshed.reload.revision);
                task.error = None;
            }
            Err(error) => {
                task.status = crate::runtime::ControlProviderRefreshTaskStatus::Failed;
                task.error = Some(bounded_provider_refresh_error(&error));
            }
        }
    }

    pub(crate) async fn force_refresh_providers_request(
        &self,
        id: Option<&str>,
    ) -> std::result::Result<
        crate::runtime::ControlProviderRefreshResult,
        ProviderRefreshRequestError,
    > {
        let _refresh_guard = self
            .provider_refresh_lock
            .try_lock()
            .map_err(|_| ProviderRefreshRequestError::Busy)?;
        let snap = self.current();
        let base_dir = self.profile_path.parent().unwrap_or_else(|| Path::new("."));
        let inventory = list_external_providers(
            &snap.profile,
            snap.engine.table(),
            &self.directories.cache_dir,
            base_dir,
        );
        if inventory.is_empty() {
            return Err(ProviderRefreshRequestError::Disabled);
        }

        let selected = if let Some(id) = id {
            let Some(provider) = find_external_provider(&inventory, id).cloned() else {
                return Err(ProviderRefreshRequestError::NotFound);
            };
            Some(provider)
        } else {
            None
        };
        let plan = snap.provider_refresh;

        self.provider_refresh_state.begin_attempt();
        self.events.publish(
            "provider.refresh-requested",
            serde_json::json!({
                "policy_providers": plan.policy_providers,
                "ruleset_providers": plan.ruleset_providers,
                "id": selected.as_ref().map(|provider| provider.id.clone()),
            }),
        );

        let result = async {
            if let Some(provider) = selected.as_ref() {
                self.prefetch_external_provider(provider)
                    .await
                    .map_err(ProviderRefreshRequestError::Failed)?;
                // Prefetch already force-fetched the target. Rebuild strictly
                // from caches so an unrelated stale provider is not pulled as
                // a side effect of this single-source operation.
                self.activate_provider_caches()
                    .await
                    .map_err(ProviderRefreshRequestError::Failed)
            } else {
                self.refresh_providers(true)
                    .await
                    .map_err(ProviderRefreshRequestError::Failed)
            }
        }
        .await;

        let result = match result {
            Ok(reload) => {
                self.provider_refresh_state.record_success();
                self.events.publish("provider.refresh-succeeded", &reload);
                // Stamp "last updated" for the operator-visible inventory.
                // Single-target refresh may rewrite identical bytes; still bump
                // mtime so UI does not keep a multi-hour-old relative time.
                if let Some(provider) = selected.as_ref() {
                    self.touch_provider_cache(provider);
                }
                let refreshed_id = selected.as_ref().map(|provider| provider.id.clone());
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                let mut providers = self.list_providers().providers;
                for entry in &mut providers {
                    let touched = match &refreshed_id {
                        Some(id) => entry.id == *id,
                        None => true,
                    };
                    if touched {
                        entry.last_updated_unix = Some(
                            entry
                                .last_updated_unix
                                .map(|previous| previous.max(now))
                                .unwrap_or(now),
                        );
                        if entry.status == "missing" {
                            entry.status = "ready".into();
                        }
                    }
                }
                Ok(crate::runtime::ControlProviderRefreshResult {
                    schema_version: crate::runtime::CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION,
                    ok: true,
                    reload,
                    provider_refresh: self.provider_refresh_status(),
                    refreshed_id,
                    providers,
                })
            }
            Err(error) => {
                let detail = match &error {
                    ProviderRefreshRequestError::Failed(err) => format!("{err:#}"),
                    other => other.to_string(),
                };
                let consecutive_failures = self.provider_refresh_state.record_failure();
                self.events.publish(
                    "provider.refresh-failed",
                    serde_json::json!({
                        "error": detail,
                        "consecutive_failures": consecutive_failures,
                        "operator_requested": true,
                        "id": id,
                    }),
                );
                Err(error)
            }
        };
        self.provider_refresh_notify.notify_one();
        result
    }

    fn touch_provider_cache(&self, provider: &ExternalProvider) {
        if provider.source_kind != "remote" {
            return;
        }
        let (cache_dir, namespace) = if provider.type_name == "policy-group" {
            (self.directories.cache_dir.join("policy-path"), "")
        } else {
            (self.directories.cache_dir.clone(), "ruleset")
        };
        let _ = crate::runtime::provider::remote_cache::touch_cache_mtime(
            &cache_dir,
            namespace,
            &provider.source,
        );
    }

    async fn prefetch_external_provider(&self, provider: &ExternalProvider) -> Result<()> {
        if provider.source_kind != "remote" {
            // Local files are re-read during the subsequent reload.
            return Ok(());
        }
        let snap = self.current();
        let base_dir = self
            .profile_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        let interval = Duration::from_secs(provider.update_interval_seconds.max(1));
        let (cache_dir, namespace, resource_kind) = if provider.type_name == "policy-group" {
            (
                self.directories.cache_dir.join("policy-path"),
                "",
                "policy-path",
            )
        } else {
            (self.directories.cache_dir.clone(), "ruleset", "ruleset")
        };
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            force_refresh: true,
            cache_only: false,
            allow_stale_on_error: false,
            cache_writes: true,
            ..Default::default()
        };
        crate::runtime::provider::remote_cache::load_text_with_policy(
            &provider.source,
            &base_dir,
            namespace,
            resource_kind,
            interval,
            &opts,
            &fetch_policy,
        )
        .await
        .with_context(|| {
            format!(
                "force-fetch {} provider {} from {}",
                provider.type_name,
                provider.id,
                crate::runtime::provider::remote_cache::redact_remote_url(&provider.source)
            )
        })?;
        Ok(())
    }

    async fn refresh_providers(
        &self,
        force_refresh: bool,
    ) -> Result<crate::runtime::ControlReload> {
        self.reload_snapshot(true, force_refresh, false).await
    }

    async fn activate_provider_caches(&self) -> Result<crate::runtime::ControlReload> {
        self.reload_snapshot(true, false, true).await
    }

    async fn reload_snapshot(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        self.reload_snapshot_locked(
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
        )
        .await
    }

    async fn reload_snapshot_locked(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
    ) -> Result<crate::runtime::ControlReload> {
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let revision = current
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let profile_path = self.active_profile_path();
        let current_stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate_stores = if current_stores.profile == profile_path {
            current_stores
        } else {
            Arc::new(RuntimeStores::open(&profile_path, &self.directories.state_dir).await)
        };
        let snap = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &candidate_stores.selection,
            &candidate_stores.group_runtime,
            &candidate_stores.fake_ip,
            &candidate_stores.device,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: provider_cache_only || !scheduled_provider_refresh,
                force_provider_refresh,
                policy_path_cache_only: provider_cache_only || !scheduled_provider_refresh,
                remote_cache_only: provider_cache_only,
                remote_cache_writes: true,
                require_complete_policy_paths: scheduled_provider_refresh,
                activate_runtime_state: true,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                installed_modules_dir: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await?;
        let changes = reload_changes(&current, &snap, &self.transparent.reload_config)?;
        let reload = crate::runtime::ControlReload {
            schema_version: crate::runtime::CONTROL_RELOAD_SCHEMA_VERSION,
            ok: true,
            message: format!(
                "reloaded {} groups={} leaves={} rules={}",
                snap.profile_path.display(),
                snap.engine.table().groups.len(),
                snap.engine.table().leaves.len(),
                snap.router.rule_count(),
            ),
            revision: snap.revision,
            profile: snap.profile_path.display().to_string(),
            loaded_at_unix: snap.loaded_at_unix,
            groups: snap.engine.table().groups.len(),
            leaves: snap.engine.table().leaves.len(),
            rules: snap.router.rule_count(),
            classification: changes.classification(),
            hot_applied: changes.hot_applied,
            restart_required: changes.restart_required,
        };
        let candidate_gateway = snap.gateway.as_ref();
        let current_plan = self
            .transparent
            .reload_config
            .candidate_listener_security
            .plan(&current.profile);
        let candidate_plan = self
            .transparent
            .reload_config
            .candidate_listener_security
            .plan(&snap.profile);
        let current_mtproto_listen = current
            .mtproto
            .as_ref()
            .map(|runtime| runtime.config.listen_addr())
            .transpose()
            .context("current MTProto listen address")?;
        let candidate_mtproto_listen = snap
            .mtproto
            .as_ref()
            .map(|runtime| runtime.config.listen_addr())
            .transpose()
            .context("candidate MTProto listen address")?;
        let candidate_startup = self
            .transparent
            .reload_config
            .candidate_startup(&snap.profile)?;
        let mut routes_applied = false;
        if let Some(routes) = &self.transparent.routes {
            let gateway = candidate_gateway
                .as_ref()
                .context("TUN route reload lost its gateway policy")?;
            routes
                .lock()
                .map_err(|_| anyhow::anyhow!("TUN route manager lock is poisoned"))?
                .reconcile(&snap.profile, gateway.plan())
                .context("apply reloaded TUN route plan")?;
            routes_applied = true;
        }
        let mut tproxy_applied = false;
        if let Some(tproxy) = &self.transparent.tproxy {
            let gateway = candidate_gateway
                .as_ref()
                .context("Linux TPROXY reload lost its gateway policy")?;
            let result = tproxy
                .lock()
                .map_err(|_| anyhow::anyhow!("Linux TPROXY manager lock is poisoned"))?
                .reconcile(&snap.profile, gateway.plan())
                .context("apply reloaded Linux TPROXY plan");
            if let Err(error) = result {
                let rollback = self.rollback_reload_network(&current, false, routes_applied);
                return Err(reload_activation_failure(error, rollback));
            }
            tproxy_applied = true;
        }
        {
            let mut listeners = self.listeners.lock().await;
            let result = listeners
                .reconcile(
                    candidate_plan.data_addrs(),
                    candidate_mtproto_listen,
                    snap.port_forwarding.iter().cloned().collect(),
                )
                .await
                .context("migrate reusable listeners");
            if let Err(error) = result {
                let mut rollback = Vec::new();
                if let Err(rollback_error) = listeners
                    .reconcile(
                        current_plan.data_addrs(),
                        current_mtproto_listen,
                        current.port_forwarding.iter().cloned().collect(),
                    )
                    .await
                    .context("restore previous listeners")
                {
                    rollback.push(rollback_error);
                }
                drop(listeners);
                rollback.extend(self.rollback_reload_network(
                    &current,
                    tproxy_applied,
                    routes_applied,
                ));
                return Err(reload_activation_failure(error, rollback));
            }
        }
        if self.profile_log_reload
            && let Err(error) = self.log_filter.reload(tracing_subscriber::EnvFilter::new(
                snap.general.loglevel.env_filter(),
            ))
        {
            warn!(%error, "log filter reload failed; keeping the previous filter");
        }
        self.transparent
            .reload_config
            .apply_hot_listeners(&candidate_startup);
        snap.engine
            .inherit_compatible_group_state(&current.engine)
            .await;
        // Provider downloads are intentionally complete before taking this
        // short lock. Re-apply the latest persisted choices under the same
        // lock as the snapshot swap so a selection made while the candidate
        // was loading cannot be lost at activation.
        let (prev, selection_warnings) = {
            let _selection_guard = self.selection_lock.lock().await;
            let _outbound_guard = self.outbound_lock.lock().await;
            if let Some(policy) = snap
                .router
                .inherit_outbound_mode(&current.router, snap.engine.table())
            {
                self.events.publish(
                    "outbound.fallback",
                    serde_json::json!({
                        "revision": snap.revision,
                        "policy": policy,
                        "mode": "rule",
                    }),
                );
            }
            let selection_warnings =
                apply_group_selections(&snap.engine, &candidate_stores.selection, Vec::new()).await;
            snap.engine
                .attach_connection_log(Arc::clone(&self.conn_log));
            bind_script_runtime(&snap, &self.events, self.script_control_plane());
            let previous = self.state.swap(snap);
            self.stores.store(Arc::clone(&candidate_stores));
            (previous, selection_warnings)
        };
        // Abort previous hijack listeners so :53 can re-bind.
        prev.hijack.abort();
        log_selection_warning_entries(&selection_warnings);
        if scheduled_provider_refresh {
            info!(
                revision = reload.revision,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "provider refresh activated"
            );
        } else {
            info!(
                revision = reload.revision,
                profile = %reload.profile,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "runtime reloaded"
            );
        }
        Ok(reload)
    }

    fn rollback_reload_network(
        &self,
        current: &RuntimeSnapshot,
        tproxy_applied: bool,
        routes_applied: bool,
    ) -> Vec<anyhow::Error> {
        let mut errors = Vec::new();
        let Some(gateway) = current.gateway.as_ref() else {
            if tproxy_applied || routes_applied {
                errors.push(anyhow::anyhow!(
                    "previous runtime snapshot has no gateway plan"
                ));
            }
            return errors;
        };
        if tproxy_applied && let Some(tproxy) = &self.transparent.tproxy {
            let result = tproxy
                .lock()
                .map_err(|_| anyhow::anyhow!("Linux TPROXY manager lock is poisoned"))
                .and_then(|mut manager| manager.reconcile(&current.profile, gateway.plan()))
                .context("restore previous Linux TPROXY plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        if routes_applied && let Some(routes) = &self.transparent.routes {
            let result = routes
                .lock()
                .map_err(|_| anyhow::anyhow!("TUN route manager lock is poisoned"))
                .and_then(|mut manager| manager.reconcile(&current.profile, gateway.plan()))
                .context("restore previous TUN route plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        errors
    }

    async fn validate_profile_candidate_locked(
        &self,
        profile_path: &Path,
        installed_modules_dir: Option<&Path>,
    ) -> Result<()> {
        let current = self.state.load_full();
        let revision = current
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate = load_snapshot_at_revision(
            profile_path,
            Vec::new(),
            revision,
            &stores.selection,
            &stores.group_runtime,
            &stores.fake_ip,
            &stores.device,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: true,
                force_provider_refresh: false,
                policy_path_cache_only: true,
                remote_cache_only: false,
                remote_cache_writes: false,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                installed_modules_dir,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await?;
        reload_changes(&current, &candidate, &self.transparent.reload_config)?;
        Ok(())
    }

    pub(crate) fn provider_refresh_status(&self) -> crate::runtime::ControlProviderRefresh {
        self.provider_refresh_state.snapshot()
    }

    pub async fn select_group(
        &self,
        group: &str,
        member: &str,
    ) -> Result<crate::runtime::ControlGroupSelection> {
        self.select_group_with_options(group, member, true).await
    }

    pub async fn select_group_with_options(
        &self,
        group: &str,
        member: &str,
        retest_active: bool,
    ) -> Result<crate::runtime::ControlGroupSelection> {
        let _selection_guard = self.selection_lock.lock().await;
        let snap = self.state.load_full();
        let (group, member) = snap.engine.canonical_selection(group, member)?;
        let override_active = snap
            .engine
            .table()
            .find_group(&group)
            .is_some_and(|group| group.kind.supports_manual_override());
        let stores = self.current_stores();
        stores
            .selection
            .set(group.clone(), member.clone())
            .await
            .context("persist group selection")?;
        snap.engine.select_member(&group, &member).await?;
        let active_retest = if retest_active {
            let summary = snap.engine.retest_active_routes_for_group(&group).await?;
            Some(client::ControlActiveRetest {
                examined: summary.examined,
                pending: summary.pending,
                unaffected: summary.unaffected,
                unchanged: summary.unchanged,
                kill_requested: summary.kill_requested,
                indeterminate: summary.indeterminate > 0,
            })
        } else {
            None
        };
        let selection = crate::runtime::ControlGroupSelection {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            group,
            member,
            override_active,
            active_retest,
        };
        self.events.publish("group.selected", &selection);
        Ok(selection)
    }

    pub async fn clear_group_selection_with_options(
        &self,
        group: &str,
        retest_active: bool,
    ) -> Result<crate::runtime::ControlGroupSelection> {
        let _selection_guard = self.selection_lock.lock().await;
        let snap = self.state.load_full();
        let definition = snap
            .engine
            .table()
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        if !definition.kind.supports_manual_selection() {
            anyhow::bail!(
                "policy group `{}` ({}) does not support manual selection",
                definition.name,
                definition.kind.as_str()
            );
        }
        let group = definition.name.clone();
        let stores = self.current_stores();
        stores
            .selection
            .remove(&group)
            .await
            .context("persist cleared group selection")?;
        snap.engine.clear_member_selection(&group).await?;
        let member = snap
            .engine
            .current_selection(&group)
            .await
            .with_context(|| format!("policy group `{group}` has no members"))?;
        let active_retest = if retest_active {
            let summary = snap.engine.retest_active_routes_for_group(&group).await?;
            Some(client::ControlActiveRetest {
                examined: summary.examined,
                pending: summary.pending,
                unaffected: summary.unaffected,
                unchanged: summary.unchanged,
                kill_requested: summary.kill_requested,
                indeterminate: summary.indeterminate > 0,
            })
        } else {
            None
        };
        let selection = crate::runtime::ControlGroupSelection {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            group,
            member,
            override_active: false,
            active_retest,
        };
        self.events.publish("group.selection_cleared", &selection);
        Ok(selection)
    }

    pub async fn list_groups(&self) -> crate::runtime::ControlGroups {
        let snap = self.state.load_full();
        let table = snap.engine.table();
        let mut out = Vec::new();
        for name in &table.group_order {
            let Some(g) = table.groups.get(name) else {
                continue;
            };
            let selection = snap.engine.current_selection_snapshot(name).await;
            let selected = selection
                .as_ref()
                .and_then(|selection| selection.selected.clone());
            let override_member = snap.engine.current_override(name).await;
            let smart = snap.engine.smart_group_report(g).await;
            let probe_snapshots = snap.engine.group_probe_snapshots(g).await;
            let udp_probe_snapshots = snap.engine.group_udp_probe_snapshots(g).await;
            let member_info = g
                .members
                .iter()
                .map(|member| {
                    control_group_member_info(
                        table,
                        member,
                        probe_snapshots.get(member),
                        udp_probe_snapshots.get(member),
                    )
                })
                .collect();
            out.push(crate::runtime::ControlGroup {
                name: name.clone(),
                kind: g.kind.as_str().into(),
                members: g.members.clone(),
                member_info,
                hidden: g.hidden,
                selected,
                selection_basis: selection.map(|selection| selection.basis.into()),
                override_member,
                underlying_proxy: g.underlying.clone(),
                smart,
            });
        }
        crate::runtime::ControlGroups {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            groups: out,
        }
    }

    async fn selected_group_member(&self, group: &str) -> Option<String> {
        let snap = self.state.load_full();
        let group = snap.engine.table().find_group(group)?;
        snap.engine.current_selection(&group.name).await
    }

    pub async fn list_policies(&self) -> crate::runtime::ControlPolicies {
        let snap = self.state.load_full();
        let engine_scope = format!("{:p}", Arc::as_ptr(&snap.engine));
        let directories = snap.engine.runtime_directories().clone();
        let dial_options = snap.engine.dial_options();
        let policies = snap
            .engine
            .table()
            .leaves
            .iter()
            .map(|(name, leaf)| {
                let tailscale = match &leaf.outbound {
                    crate::runtime::outbound::Outbound::Tailscale(config) => {
                        Some(Arc::clone(config))
                    }
                    _ => None,
                };
                let wireguard = match &leaf.outbound {
                    crate::runtime::outbound::Outbound::WireGuard(config) => {
                        Some(Arc::clone(config))
                    }
                    _ => None,
                };
                (
                    name.clone(),
                    leaf.outbound.kind().to_string(),
                    leaf.outbound.udp_capable(),
                    leaf.underlying.clone(),
                    tailscale,
                    wireguard,
                    leaf.physical_dial_options(dial_options).ecn,
                )
            })
            .collect::<Vec<_>>();
        let mut policies = stream::iter(policies)
            .map(
                |(name, policy_type, udp, underlying, tailscale, wireguard, ecn)| {
                    let engine_scope = engine_scope.clone();
                    let directories = directories.clone();
                    async move {
                        let chained = underlying
                            .as_deref()
                            .is_some_and(|policy| !policy.eq_ignore_ascii_case("DIRECT"));
                        let scope = format!(
                            "{engine_scope}:{name}:{}",
                            underlying.as_deref().unwrap_or("DIRECT")
                        );
                        let tailscale = match tailscale {
                            Some(config) => {
                                let status = crate::runtime::outbound::tailscale::runtime_status(
                                    &scope,
                                    &config,
                                    &directories,
                                    chained,
                                    POLICY_STATUS_TIMEOUT,
                                )
                                .await;
                                Some(control_tailscale_status(status))
                            }
                            None => None,
                        };
                        let wireguard = wireguard.map(|config| {
                            let status = crate::runtime::outbound::wireguard::runtime_status(
                                &scope, &config, ecn, chained,
                            );
                            control_wireguard_status(status)
                        });
                        crate::runtime::ControlPolicy {
                            name,
                            r#type: policy_type,
                            udp,
                            underlying_proxy: underlying,
                            tailscale,
                            wireguard,
                        }
                    }
                },
            )
            .buffer_unordered(POLICY_STATUS_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        policies.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.name.cmp(&right.name))
        });
        crate::runtime::ControlPolicies {
            schema_version: crate::runtime::CONTROL_POLICIES_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            policies,
        }
    }

    pub async fn test_group(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<crate::runtime::ControlGroupTest> {
        let snap = self.state.load_full();
        let definition = snap
            .engine
            .table()
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        let group = definition.name.clone();
        let results = snap
            .engine
            .test_group(&group, member, Some(Arc::clone(&snap.dns)))
            .await?;
        let results: Vec<_> = results
            .into_iter()
            .map(|result| crate::runtime::ControlGroupTestResult {
                member: result.member,
                ok: result.ok,
                latency_ms: result.latency_ms,
                error: result.error,
                udp_ok: result.udp.as_ref().map(|udp| udp.ok),
                udp_latency_ms: result.udp.as_ref().and_then(|udp| udp.latency_ms),
                udp_error: result.udp.and_then(|udp| udp.error),
            })
            .collect();
        let test = crate::runtime::ControlGroupTest {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: results.iter().all(|result| result.ok),
            revision: snap.revision,
            group,
            results,
        };
        self.events.publish("group.test-completed", &test);
        Ok(test)
    }

    pub(crate) async fn test_policies_http_api(&self, body: &Value) -> Result<Value> {
        let Some(names) = body.get("policy_names").and_then(Value::as_array) else {
            return Ok(control_error_value("policy_names is required"));
        };
        let names = names
            .iter()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        let Some(url) = body.get("url").and_then(Value::as_str) else {
            return Ok(control_error_value("url is required"));
        };
        match self.test_policies(&names, url).await {
            Ok(results) => Ok(serde_json::json!({
                "ok": results.iter().all(|result| result.ok),
                "results": results
                    .into_iter()
                    .map(|result| {
                        serde_json::json!({
                            "policy": result.member,
                            "ok": result.ok,
                            "latency_ms": result.latency_ms,
                            "error": result.error,
                        })
                    })
                    .collect::<Vec<_>>(),
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub async fn test_policies(
        &self,
        names: &[String],
        url: &str,
    ) -> Result<Vec<crate::runtime::ControlGroupTestResult>> {
        let snap = self.state.load_full();
        let results = snap
            .engine
            .test_policies(names, url, Some(Arc::clone(&snap.dns)))
            .await?;
        Ok(results
            .into_iter()
            .map(|result| crate::runtime::ControlGroupTestResult {
                member: result.member,
                ok: result.ok,
                latency_ms: result.latency_ms,
                error: result.error,
                udp_ok: None,
                udp_latency_ms: None,
                udp_error: None,
            })
            .collect())
    }

    pub async fn query_dns(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
    ) -> Result<crate::runtime::ControlDnsQuery> {
        let snap = self.state.load_full();
        let diagnostic = snap.dns.query_diagnostic(name, qtype, client_mode).await?;
        let addresses = diagnostic
            .addresses
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>();
        Ok(crate::runtime::ControlDnsQuery {
            schema_version: crate::runtime::CONTROL_DNS_SCHEMA_VERSION,
            ok: !addresses.is_empty(),
            revision: snap.revision,
            name: diagnostic.name,
            qtype: if qtype == 1 { "A" } else { "AAAA" }.into(),
            mode: if client_mode { "client" } else { "real" }.into(),
            source: diagnostic.source,
            cached: diagnostic.cached,
            addresses,
            steps: diagnostic.steps,
        })
    }

    pub async fn flush_dns(&self) -> Result<crate::runtime::ControlDnsFlush> {
        let snap = self.state.load_full();
        let result = snap.dns.flush().await?;
        let flushed = crate::runtime::ControlDnsFlush {
            schema_version: crate::runtime::CONTROL_DNS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            cache_entries_removed: result.cache_entries_removed,
            fake_ip_entries_removed: result.fake_ip_entries_removed,
            real_ip_mappings_removed: result.real_ip_mappings_removed,
        };
        self.events.publish("dns.flushed", &flushed);
        Ok(flushed)
    }

    pub(crate) async fn surge_dns_cache(&self) -> Value {
        const MAX_DNS_CACHE_DUMP: usize = 256;
        let entries = self.current().dns.dump_cache(MAX_DNS_CACHE_DUMP).await;
        serde_json::json!({
            "dnsCache": entries
                .into_iter()
                .map(|entry| {
                    serde_json::json!({
                        "domain": entry.domain,
                        "address": entry.address,
                        "expires": entry.expires_in,
                    })
                })
                .collect::<Vec<_>>(),
        })
    }

    pub(crate) async fn surge_dns_delay(&self) -> Value {
        match self.current().dns.measure_delay().await {
            Ok(delay) => serde_json::json!({ "delay": delay }),
            Err(error) => control_error_value(error),
        }
    }

    pub(crate) fn list_profile_names(&self) -> Vec<String> {
        let current = self.active_profile_path();
        let dir = current.parent().unwrap_or_else(|| Path::new("."));
        let mut names = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|entry| {
                        let path = entry.path();
                        if path.extension().and_then(|ext| ext.to_str()) == Some("conf") {
                            path.file_stem()
                                .and_then(|name| name.to_str())
                                .map(ToOwned::to_owned)
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        names.sort();
        names.dedup();
        names
    }

    fn resolve_named_profile(&self, name: &str) -> Result<PathBuf> {
        let name = name.trim();
        ensure!(!name.is_empty(), "profile name is required");
        ensure!(
            !name.contains('/') && !name.contains('\\') && !name.contains(".."),
            "profile name must be a basename"
        );
        let current = self.active_profile_path();
        let dir = current.parent().unwrap_or_else(|| Path::new("."));
        let path = dir.join(format!("{name}.conf"));
        ensure!(path.is_file(), "profile `{name}` was not found");
        Ok(path)
    }

    pub(crate) fn check_named_profile(&self, name: &str) -> Result<()> {
        let path = self.resolve_named_profile(name)?;
        let profile = crate::profile::parse_file(
            &path,
            &crate::profile::ParseOptions {
                expand_includes: true,
                base_dir: path.parent().map(Path::to_path_buf),
                ..Default::default()
            },
        )?;
        let report = crate::profile::validate(
            &profile,
            &crate::profile::ValidateOptions {
                ruleset_base_dir: path.parent().map(Path::to_path_buf),
                ..Default::default()
            },
        );
        if !report.ok() {
            let first = report
                .diagnostics
                .iter()
                .find(|diag| diag.severity == crate::profile::Severity::Error)
                .map(|diag| diag.message.clone())
                .unwrap_or_else(|| "profile check failed".into());
            bail!("{first}");
        }
        Ok(())
    }

    pub(crate) fn export_current_profile(&self, sensitive: bool) -> Result<String> {
        let path = self.active_profile_path();
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        if sensitive {
            bail!("exporting unredacted profile text is not allowed");
        }
        Ok(crate::runtime::control::effective::redact_profile_text(
            &text,
        ))
    }

    pub(crate) async fn switch_named_profile(&self, name: &str) -> Result<Value> {
        let _reload_guard = self.reload_lock.lock().await;
        self.check_named_profile(name)?;
        let next = self.resolve_named_profile(name)?;
        let previous = self.active_profile_path();
        {
            let mut guard = self
                .active_profile
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *guard = next;
        }
        match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => {
                self.provider_refresh_notify.notify_one();
                self.events.publish("runtime.reloaded", &reload);
                Ok(serde_json::json!({
                    "ok": true,
                    "name": name.trim(),
                    "revision": reload.revision,
                }))
            }
            Err(error) => {
                let mut guard = self
                    .active_profile
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = previous;
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": format!("{error:#}") }),
                );
                Err(error)
            }
        }
    }

    pub(crate) fn surge_profile_list(&self) -> Value {
        serde_json::json!({ "profiles": self.list_profile_names() })
    }

    pub(crate) fn surge_profile_check(&self, body: &Value) -> Value {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return control_error_value("name is required");
        };
        match self.check_named_profile(name) {
            Ok(()) => serde_json::json!({ "error": serde_json::Value::Null }),
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(crate) fn surge_current_profile(&self, query: &BTreeMap<String, String>) -> Result<Value> {
        let sensitive = query
            .get("sensitive")
            .map(|value| value != "0" && value != "false")
            .unwrap_or(false);
        match self.export_current_profile(sensitive) {
            Ok(profile) => Ok(serde_json::json!({ "profile": profile })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(crate) async fn surge_profile_switch(&self, body: &Value) -> Result<Value> {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return Ok(control_error_value("name is required"));
        };
        match self.switch_named_profile(name).await {
            Ok(value) => Ok(value),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(crate) fn surge_modules(&self) -> Value {
        match self.list_modules() {
            Ok(value) => value,
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(crate) async fn surge_modules_update(&self, body: &Value) -> Result<Value> {
        match self.update_modules(body).await {
            Ok(value) => Ok(value),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    fn module_catalog(&self) -> Result<crate::runtime::modules::ModuleCatalog> {
        crate::runtime::modules::ModuleCatalog::open(&self.directories.state_dir)
    }

    fn listed_profile_modules(&self) -> Result<Vec<String>> {
        let path = self.active_profile_path();
        let profile = crate::profile::parse_file(
            &path,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .with_context(|| format!("parse {}", path.display()))?;
        crate::profile::profile_module_names(&profile).map_err(|error| anyhow::anyhow!("{error}"))
    }

    fn list_modules(&self) -> Result<Value> {
        let catalog = self.module_catalog()?;
        let installed = catalog.list()?;
        let profile_names = self.listed_profile_modules().unwrap_or_default();
        let mut available = profile_names.clone();
        for module in &installed {
            if !available.iter().any(|name| name == &module.name) {
                available.push(module.name.clone());
            }
        }
        available.sort();
        let mut enabled = profile_names;
        for module in &installed {
            if module.enabled && !enabled.iter().any(|name| name == &module.name) {
                enabled.push(module.name.clone());
            }
        }
        enabled.sort();
        let modules = installed
            .into_iter()
            .map(|module| {
                serde_json::json!({
                    "name": module.name,
                    "url": module.url,
                    "enabled": module.enabled,
                    "source": "installed",
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::json!({
            "ok": true,
            "enabled": enabled,
            "available": available,
            "modules": modules,
        }))
    }

    async fn update_modules(&self, body: &Value) -> Result<Value> {
        if let Some(name) = body.get("uninstall").and_then(Value::as_str) {
            let name = name.to_owned();
            return self
                .commit_module_update(move |catalog| catalog.uninstall(&name))
                .await;
        }
        if let Some(names) = body.get("uninstall").and_then(Value::as_array) {
            let mut uninstall = Vec::with_capacity(names.len());
            for value in names {
                let Some(name) = value.as_str() else {
                    return Ok(control_error_value("uninstall names must be strings"));
                };
                uninstall.push(name.to_owned());
            }
            return self
                .commit_module_update(move |catalog| {
                    for name in uninstall {
                        catalog.uninstall(&name)?;
                    }
                    Ok(())
                })
                .await;
        }
        if let Some(url) = body.get("url").and_then(Value::as_str) {
            let Some(name) = body.get("name").and_then(Value::as_str) else {
                return Ok(control_error_value("name is required to install a module"));
            };
            let text = self.fetch_module_text(url).await?;
            let name = name.to_owned();
            let url = url.to_owned();
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            return self
                .commit_module_update(move |catalog| {
                    catalog.install(&name, &url, text.as_bytes())?;
                    catalog.set_enabled(&name, enabled)?;
                    Ok(())
                })
                .await;
        }
        let mut toggles = Vec::new();
        if let Some(object) = body.as_object() {
            for (name, value) in object {
                if matches!(
                    name.as_str(),
                    "url" | "name" | "enabled" | "uninstall" | "ok"
                ) {
                    continue;
                }
                let Some(enabled) = value.as_bool() else {
                    return Ok(control_error_value(format!(
                        "module `{name}` toggle must be a boolean"
                    )));
                };
                toggles.push((name.clone(), enabled));
            }
        }
        if toggles.is_empty() {
            return Ok(control_error_value(
                "module update requires url+name, uninstall, or name toggles",
            ));
        }
        self.commit_module_update(move |catalog| {
            for (name, enabled) in toggles {
                catalog.set_enabled(&name, enabled)?;
            }
            Ok(())
        })
        .await
    }

    async fn commit_module_update<F>(&self, mutate: F) -> Result<Value>
    where
        F: FnOnce(&crate::runtime::modules::ModuleCatalog) -> Result<()>,
    {
        let _reload_guard = self.reload_lock.lock().await;
        let catalog = self.module_catalog()?;
        let stage = catalog.stage()?;
        mutate(stage.catalog())?;
        let profile_path = self.active_profile_path();
        self.validate_profile_candidate_locked(&profile_path, Some(stage.catalog().root()))
            .await?;
        let commit = stage.commit()?;
        let reload = match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => reload,
            Err(error) => {
                let message = format!("{error:#}");
                if let Err(rollback) = commit.rollback() {
                    self.events.publish(
                        "runtime.reload-failed",
                        serde_json::json!({ "error": message }),
                    );
                    bail!("module reload failed: {message}; catalog rollback failed: {rollback:#}");
                }
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": message }),
                );
                return Ok(control_error_value(message));
            }
        };
        commit.finish();
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", &reload);
        self.list_modules()
    }

    async fn fetch_module_text(&self, url: &str) -> Result<String> {
        // Loopback installs are a control-plane action and must not depend on
        // the current group selection. Public HTTPS still follows runtime policy.
        let fetch_policy = if url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]")
        {
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::default()
        } else {
            let snap = self.current();
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                Arc::clone(&snap.geoip),
            )
        };
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            url,
            Path::new("."),
            "modules",
            "module",
            Duration::ZERO,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                max_bytes: 1024 * 1024,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await
        .with_context(|| {
            format!(
                "fetch module {}",
                crate::runtime::provider::remote_cache::redact_remote_url(url)
            )
        })?;
        Ok(text)
    }
}

fn control_wireguard_status(
    status: crate::runtime::outbound::wireguard::WireGuardRuntimeStatus,
) -> crate::runtime::ControlWireGuardStatus {
    crate::runtime::ControlWireGuardStatus {
        state: status.state,
        transport: status.transport,
        local_addresses: status.local_addresses,
        dns_servers: status.dns_servers,
        active_tcp: status.active_tcp,
        active_udp: status.active_udp,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlWireGuardPeerStatus {
                endpoint: peer.endpoint,
                transport: peer.transport,
                transport_endpoint: peer.transport_endpoint,
                allowed_ip_routes: peer.allowed_ip_routes,
                handshake_state: peer.handshake_state,
                last_handshake_age_ms: peer.last_handshake_age_ms,
                error: peer.error,
            })
            .collect(),
        error: status.error,
    }
}

fn control_tailscale_status(
    status: crate::runtime::outbound::tailscale::TailscaleRuntimeStatus,
) -> crate::runtime::ControlTailscaleStatus {
    crate::runtime::ControlTailscaleStatus {
        state: status.state,
        backend_state: status.backend_state,
        control_host: status.control_host,
        configured_hostname: status.configured_hostname,
        hostname: status.hostname,
        dns_name: status.dns_name,
        addresses: status.addresses,
        active_connections: status.active_connections,
        transport: status.transport,
        exit_node_selector: status.exit_node_selector,
        selected_exit_node: status.selected_exit_node,
        home_derp: status.home_derp,
        magic_dns_suffix: status.magic_dns_suffix,
        dns_servers: status.dns_servers,
        health_issues: status.health_issues,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlTailscalePeerStatus {
                name: peer.name,
                addresses: peer.addresses,
                online: peer.online,
                active: peer.active,
                path: peer.path,
                endpoint: peer.endpoint,
                relay: peer.relay,
                last_handshake: peer.last_handshake,
                exit_node_candidate: peer.exit_node_candidate,
            })
            .collect(),
        error: status.error,
    }
}

/// Resolve a group member name to protocol metadata for UI labels.
fn control_group_member_info(
    table: &PolicyTable,
    member: &str,
    last_test: Option<&crate::runtime::group::GroupProbeSnapshot>,
    last_udp_test: Option<&crate::runtime::group::GroupUdpProbeSnapshot>,
) -> crate::runtime::ControlGroupMemberInfo {
    let (member_type, udp) = if member.eq_ignore_ascii_case("DIRECT") {
        ("direct", true)
    } else if crate::runtime::reject::RejectPolicy::from_name(member).is_some() {
        ("reject", false)
    } else if let Some(leaf) = table.find_leaf(member) {
        (leaf.outbound.kind(), leaf.outbound.udp_capable())
    } else if let Some(group) = table.find_group(member) {
        (
            group.kind.as_str(),
            // Nested groups may resolve to UDP-capable leaves; keep the label
            // conservative and omit UDP unless every expanded leaf is known.
            false,
        )
    } else {
        ("unknown", false)
    };
    crate::runtime::ControlGroupMemberInfo {
        name: member.to_string(),
        r#type: member_type.into(),
        udp,
        last_test_ok: last_test.map(|snapshot| snapshot.ok),
        last_test_ms: last_test.and_then(|snapshot| snapshot.latency_ms),
        last_test_at_unix_ms: last_test.map(|snapshot| snapshot.checked_at_unix_ms),
        last_udp_test_ok: last_udp_test.map(|snapshot| snapshot.ok),
        last_udp_test_ms: last_udp_test.and_then(|snapshot| snapshot.latency_ms),
        last_udp_test_at_unix_ms: last_udp_test.map(|snapshot| snapshot.checked_at_unix_ms),
    }
}

fn control_latency_histogram(
    snapshot: crate::runtime::stats::LatencyHistogramSnapshot,
) -> crate::runtime::ControlLatencyHistogram {
    crate::runtime::ControlLatencyHistogram {
        buckets: crate::runtime::stats::LATENCY_BUCKETS_MS
            .into_iter()
            .zip(snapshot.buckets)
            .map(
                |(upper_bound_ms, count)| crate::runtime::ControlLatencyBucket {
                    upper_bound_ms,
                    count,
                },
            )
            .collect(),
        count: snapshot.count,
        sum_microseconds: snapshot.sum_microseconds,
    }
}

#[derive(Debug)]
struct ReloadChanges {
    hot_applied: Vec<crate::runtime::ControlReloadChange>,
    restart_required: Vec<crate::runtime::ControlReloadChange>,
}

impl ReloadChanges {
    fn classification(&self) -> crate::runtime::ControlReloadClassification {
        use crate::runtime::ControlReloadClassification::{
            HotApply, Mixed, NoChange, RestartRequired,
        };
        match (
            self.hot_applied.is_empty(),
            self.restart_required.is_empty(),
        ) {
            (true, true) => NoChange,
            (false, true) => HotApply,
            (true, false) => RestartRequired,
            (false, false) => Mixed,
        }
    }
}

fn invalid_reload_preview(
    current_revision: u64,
    code: &str,
) -> crate::runtime::ControlReloadPreview {
    crate::runtime::ControlReloadPreview {
        schema_version: crate::runtime::CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION,
        ok: false,
        classification: crate::runtime::ControlReloadClassification::Invalid,
        current_revision,
        candidate_revision: None,
        hot_applied: Vec::new(),
        restart_required: Vec::new(),
        errors: vec![crate::runtime::ControlReloadIssue {
            code: code.into(),
            message: "candidate profile could not be compiled; active runtime is unchanged".into(),
        }],
    }
}

fn reload_changes(
    current: &RuntimeSnapshot,
    candidate: &RuntimeSnapshot,
    config: &ReloadRuntimeConfig,
) -> Result<ReloadChanges> {
    let current_effective = serde_json::to_value(crate::runtime::effective_config(
        &current.profile,
        &current.profile_path,
        &config.effective,
    )?)?;
    let candidate_effective = serde_json::to_value(crate::runtime::effective_config(
        &candidate.profile,
        &candidate.profile_path,
        &config.effective,
    )?)?;
    let mut hot_applied = Vec::new();
    for (field, key) in [
        ("snapshot.dns", "dns"),
        ("snapshot.outbounds", "outbounds"),
        ("snapshot.groups", "groups"),
        ("snapshot.rules", "rules"),
        ("snapshot.providers", "providers"),
        ("snapshot.runtime", "runtime"),
    ] {
        let before = normalize_reload_value(key, &current_effective[key]);
        let after = normalize_reload_value(key, &candidate_effective[key]);
        if before != after
            || raw_reload_category_changed(field, &current.profile, &candidate.profile)
        {
            hot_applied.push(crate::runtime::ControlReloadChange {
                field: field.into(),
                before: reload_value_summary(&before),
                after: reload_value_summary(&after),
            });
        }
    }

    let candidate_startup = config.candidate_startup(&candidate.profile)?;
    let startup = config
        .startup
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    push_startup_change(
        &mut hot_applied,
        "listeners.data",
        &startup.data_listeners,
        &candidate_startup.data_listeners,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                value.join(",")
            }
        },
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.mtproto",
        &startup.mtproto_listener,
        &candidate_startup.mtproto_listener,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.port_forwarding",
        &startup.port_forwarding,
        &candidate_startup.port_forwarding,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                format!("{} configured", value.len())
            }
        },
    );
    let mut restart_required = Vec::new();
    push_startup_change(
        &mut restart_required,
        "listeners.control_tcp",
        &startup.control_tcp,
        &candidate_startup.control_tcp,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut restart_required,
        "control.authentication",
        &startup.control_auth,
        &candidate_startup.control_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.tls",
        &startup.control_tls,
        &candidate_startup.control_tls,
        |value| {
            if value.is_some() {
                "enabled".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.dashboard",
        &startup.control_dashboard,
        &candidate_startup.control_dashboard,
        |value| value.to_string(),
    );
    push_startup_change(
        &mut restart_required,
        "listeners.wifi_http_authentication",
        &startup.wifi_http_auth,
        &candidate_startup.wifi_http_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );

    Ok(ReloadChanges {
        hot_applied,
        restart_required,
    })
}

fn raw_reload_category_changed(
    field: &str,
    current: &crate::profile::Profile,
    candidate: &crate::profile::Profile,
) -> bool {
    let names: &[&str] = match field {
        "snapshot.outbounds" => &["Proxy"],
        "snapshot.groups" => &["Proxy Group"],
        "snapshot.rules" => &["Rule", "Ruleset"],
        "snapshot.runtime" => &["General"],
        _ => return false,
    };
    reload_category_fingerprint(current, names) != reload_category_fingerprint(candidate, names)
}

fn reload_category_fingerprint(
    profile: &crate::profile::Profile,
    section_names: &[&str],
) -> blake3::Hash {
    use crate::profile::Entry;

    let mut hasher = blake3::Hasher::new();
    for section in &profile.sections {
        if !section_names
            .iter()
            .any(|name| section.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        hasher.update(section.name.to_ascii_lowercase().as_bytes());
        hasher.update(&[0]);
        if let Some(argument) = section.arg.as_deref() {
            hasher.update(argument.as_bytes());
        }
        hasher.update(&[0]);
        for entry in &section.entries {
            match entry {
                Entry::KeyValue { key, value, .. } => {
                    if section.name.eq_ignore_ascii_case("General")
                        && (startup_only_general_key(key) || !sensitive_general_reload_key(key))
                    {
                        continue;
                    }
                    hasher.update(b"key\0");
                    hasher.update(key.to_ascii_lowercase().as_bytes());
                    hasher.update(&[0]);
                    hasher.update(value.trim().as_bytes());
                }
                Entry::Named { name, body, .. } => {
                    hasher.update(b"named\0");
                    hasher.update(name.as_bytes());
                    hasher.update(&[0]);
                    hasher.update(body.trim().as_bytes());
                }
                Entry::List { value, .. } => {
                    hasher.update(b"list\0");
                    hasher.update(value.trim().as_bytes());
                }
                Entry::Include { .. } | Entry::Comment { .. } => continue,
            }
            hasher.update(&[0xff]);
        }
    }
    hasher.finalize()
}

fn sensitive_general_reload_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "encrypted-dns-server" | "geoip-maxmind-url" | "proxy-test-url" | "internet-test-url"
    )
}

fn startup_only_general_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "mixed-port"
            | "port"
            | "http-port"
            | "http-listen"
            | "http-listen-port"
            | "socks-port"
            | "socks5-port"
            | "socks-listen-port"
            | "socks5-listen"
            | "http-api"
            | "external-controller-access"
            | "http-api-web-dashboard"
            | "allow-wifi-access"
            | "wifi-access-http-port"
            | "wifi-access-socks5-port"
            | "wifi-access-http-auth"
    )
}

fn normalize_reload_value(key: &str, value: &serde_json::Value) -> serde_json::Value {
    let mut value = value.clone();
    if key == "rules"
        && let Some(rules) = value.as_array_mut()
    {
        for rule in rules {
            if let Some(rule) = rule.as_object_mut() {
                rule.remove("origin");
                rule.remove("source");
                rule.remove("line");
            }
        }
    }
    value
}

fn reload_value_summary(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Array(values) => format!("{} entries", values.len()),
        serde_json::Value::Object(values) => format!("{} fields", values.len()),
        _ => "changed".into(),
    }
}

fn push_startup_change<T: PartialEq, F: Fn(&T) -> String>(
    changes: &mut Vec<crate::runtime::ControlReloadChange>,
    field: &str,
    before: &T,
    after: &T,
    summary: F,
) {
    if before != after {
        changes.push(crate::runtime::ControlReloadChange {
            field: field.into(),
            before: summary(before),
            after: summary(after),
        });
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ProviderRefreshRequestError {
    #[error("no remote policy or ruleset providers are configured")]
    Disabled,
    #[error("a provider refresh is already in progress")]
    Busy,
    #[error("provider not found")]
    NotFound,
    #[error(transparent)]
    Failed(anyhow::Error),
}

fn bounded_provider_refresh_error(error: &ProviderRefreshRequestError) -> String {
    let detail = match error {
        ProviderRefreshRequestError::Failed(error) => format!("{error:#}"),
        other => other.to_string(),
    };
    detail.chars().take(512).collect()
}

fn provider_refresh_results(
    before: &[ExternalProvider],
    after: &[crate::runtime::ControlProvider],
    selected_id: Option<&str>,
    task_succeeded: bool,
    task_error: Option<&str>,
) -> Vec<crate::runtime::ControlProviderRefreshItem> {
    before
        .iter()
        .map(|provider| {
            let refreshed = task_succeeded
                && selected_id.is_none_or(|selected| selected == provider.id)
                || !task_succeeded
                    && after
                        .iter()
                        .find(|candidate| candidate.id == provider.id)
                        .is_some_and(|candidate| {
                            candidate.last_updated_unix.is_some()
                                && candidate.last_updated_unix != provider.last_updated_unix
                        });
            let failed = !task_succeeded
                && task_error.is_some_and(|error| provider_error_mentions(provider, error));
            let status = if failed {
                crate::runtime::ControlProviderRefreshItemStatus::Failed
            } else if refreshed {
                crate::runtime::ControlProviderRefreshItemStatus::Succeeded
            } else {
                crate::runtime::ControlProviderRefreshItemStatus::Skipped
            };
            crate::runtime::ControlProviderRefreshItem {
                provider_id: provider.id.clone(),
                status,
                error: failed.then(|| task_error.unwrap_or_default().to_string()),
            }
        })
        .collect()
}

fn provider_error_mentions(provider: &ExternalProvider, error: &str) -> bool {
    if error.contains(&format!("provider {}", provider.id)) {
        return true;
    }
    let source = if crate::runtime::provider::remote_cache::looks_like_url(&provider.source) {
        crate::runtime::provider::remote_cache::redact_remote_url(&provider.source)
    } else {
        provider.source.clone()
    };
    match provider.group.as_deref() {
        Some(group) => error.contains(group) && error.contains(&source),
        None => error.to_ascii_lowercase().contains("ruleset") && error.contains(&source),
    }
}

fn control_provider_from_external(
    provider: ExternalProvider,
    refreshing: bool,
) -> crate::runtime::ControlProvider {
    let status = if refreshing {
        "refreshing".into()
    } else {
        provider.status
    };
    crate::runtime::ControlProvider {
        id: provider.id,
        type_name: provider.type_name,
        source: provider.source,
        source_kind: provider.source_kind,
        group: provider.group,
        status,
        last_updated_unix: provider.last_updated_unix,
        update_interval_seconds: provider.update_interval_seconds,
    }
}

fn readiness_report(
    revision: u64,
    runtime: crate::runtime::control::readiness::RuntimeReadinessSnapshot,
    provider: &crate::runtime::ControlProviderRefresh,
) -> crate::runtime::ControlReadiness {
    use crate::runtime::ControlReadinessStatus::{Degraded, NotReady, Ready};

    let mut checks = Vec::with_capacity(5);
    let snapshot_ready = revision > 0;
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "snapshot".into(),
        status: if snapshot_ready { Ready } else { NotReady },
        reason: if snapshot_ready {
            "active_snapshot"
        } else {
            "snapshot_unavailable"
        }
        .into(),
        expected: Some(1),
        active: Some(usize::from(snapshot_ready)),
    });

    let (runtime_status, runtime_reason) = match runtime.phase {
        RuntimePhase::Starting => (NotReady, "runtime_starting"),
        RuntimePhase::Serving => (Ready, "runtime_serving"),
        RuntimePhase::ShuttingDown => (NotReady, "runtime_shutting_down"),
    };
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "runtime".into(),
        status: runtime_status,
        reason: runtime_reason.into(),
        expected: None,
        active: None,
    });
    checks.push(component_readiness_check("listeners", runtime.listeners));
    checks.push(component_readiness_check("capture", runtime.capture));

    let (provider_status, provider_reason) = if !provider.enabled {
        (Ready, "provider_refresh_not_configured")
    } else if provider.consecutive_failures > 0 {
        // The active transaction snapshot remains usable after refresh failures.
        // Surface the operator signal without taking the data plane out of service.
        (Degraded, "provider_refresh_failed")
    } else if provider.refreshing {
        (Ready, "provider_refresh_in_progress")
    } else {
        (Ready, "provider_refresh_healthy")
    };
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "providers".into(),
        status: provider_status,
        reason: provider_reason.into(),
        expected: None,
        active: None,
    });

    let ok = checks.iter().all(|check| check.status != NotReady);
    let status = if !ok {
        NotReady
    } else if checks.iter().any(|check| check.status == Degraded) {
        Degraded
    } else {
        Ready
    };
    crate::runtime::ControlReadiness {
        schema_version: crate::runtime::CONTROL_READINESS_SCHEMA_VERSION,
        ok,
        status,
        revision: snapshot_ready.then_some(revision),
        checks,
    }
}

fn component_readiness_check(
    name: &'static str,
    counts: ComponentCounts,
) -> crate::runtime::ControlReadinessCheck {
    use crate::runtime::ControlReadinessStatus::{NotReady, Ready};

    let (status, reason) = if counts.expected == 0 {
        (Ready, format!("{name}_not_configured"))
    } else if counts.active == counts.expected {
        (Ready, format!("all_expected_{name}_active"))
    } else {
        (NotReady, format!("expected_{name}_inactive"))
    };
    crate::runtime::ControlReadinessCheck {
        name: name.into(),
        status,
        reason,
        expected: Some(counts.expected),
        active: Some(counts.active),
    }
}

pub(crate) async fn run_managed_profile_scheduler(plane: Arc<ControlPlane>) {
    loop {
        let configured = crate::profile::ManagedConfig::from_profile(&plane.current().profile);
        let Ok(Some(managed)) = configured else {
            plane.managed_notify.notified().await;
            continue;
        };
        let jitter = Duration::from_millis(rand::random::<u64>() % 5_000);
        tokio::select! {
            _ = tokio::time::sleep(managed.interval.saturating_add(jitter)) => {}
            _ = plane.managed_notify.notified() => continue,
        }
        if let Err(error) = plane.refresh_managed_profile().await {
            tracing::warn!(error = %error, "managed profile refresh failed");
        }
    }
}

impl ControlPlane {
    pub(crate) async fn refresh_managed_profile(&self) -> Result<()> {
        let snap = self.state.load_full();
        let Some(managed) = crate::profile::ManagedConfig::from_profile(&snap.profile)? else {
            return Ok(());
        };
        let source_revision = snap.revision;
        let dest = snap.profile_path.clone();
        let base_dir = dest
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            &managed.url,
            &base_dir,
            "managed-profile",
            "managed-profile",
            managed.interval,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_writes: true,
                allow_stale_on_error: !managed.strict,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await?;
        if !crate::profile::ManagedConfig::validate_downloaded_text(&text)? {
            tracing::warn!("managed profile download lost #!MANAGED-CONFIG; ignoring update");
            return Ok(());
        }

        let _reload_guard = self.reload_lock.lock().await;
        let current = self.state.load_full();
        ensure!(
            current.revision == source_revision
                && current.profile_path == dest
                && self.active_profile_path() == dest,
            "active profile changed while managed refresh was in progress"
        );

        let staged = base_dir.join(format!(
            ".managed-profile-candidate-{}-{:016x}.conf",
            std::process::id(),
            rand::random::<u64>()
        ));
        let validation = async {
            ensure!(
                crate::profile::ManagedConfig::apply_downloaded_text(&staged, &text)?,
                "managed profile candidate lost #!MANAGED-CONFIG"
            );
            self.validate_profile_candidate_locked(&staged, None).await
        }
        .await;
        let _ = std::fs::remove_file(&staged);
        validation.context("validate managed profile candidate")?;

        let previous = std::fs::read_to_string(&dest)
            .with_context(|| format!("read active managed profile {}", dest.display()))?;
        ensure!(
            crate::profile::ManagedConfig::apply_downloaded_text(&dest, &text)?,
            "managed profile candidate lost #!MANAGED-CONFIG"
        );
        let reload = match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => reload,
            Err(error) => {
                let message = format!("{error:#}");
                if let Err(rollback) =
                    crate::profile::ManagedConfig::replace_profile_text(&dest, &previous)
                {
                    self.events.publish(
                        "runtime.reload-failed",
                        serde_json::json!({ "error": message }),
                    );
                    bail!(
                        "activate managed profile failed: {message}; restoring {} failed: {rollback:#}",
                        dest.display()
                    );
                }
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": message }),
                );
                return Err(error);
            }
        };
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", &reload);
        self.managed_notify.notify_one();
        Ok(())
    }
}

pub(crate) async fn run_provider_refresh_scheduler(plane: Arc<ControlPlane>) {
    let mut retry_delay = None;
    loop {
        let plan = plane.current().provider_refresh;
        if !plan.enabled() {
            plane.provider_refresh_state.disable(plan);
            plane.provider_refresh_notify.notified().await;
            retry_delay = None;
            continue;
        }

        let retrying = retry_delay.is_some();
        let (delay, backoff) = match retry_delay.take() {
            Some(delay) => (delay, Some(delay)),
            None => match scheduled_delay(plan) {
                Some(delay) => (delay, None),
                None => {
                    plane.provider_refresh_state.disable(plan);
                    plane.provider_refresh_notify.notified().await;
                    continue;
                }
            },
        };
        plane.provider_refresh_state.schedule(plan, delay, backoff);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = plane.provider_refresh_notify.notified() => {
                retry_delay = None;
                continue;
            }
        }

        let _refresh_guard = plane.provider_refresh_lock.lock().await;
        plane.provider_refresh_state.begin_attempt();
        match plane.refresh_providers(retrying).await {
            Ok(reload) => {
                plane.provider_refresh_state.record_success();
                retry_delay = None;
                plane.events.publish("provider.refresh-succeeded", &reload);
                info!(
                    revision = reload.revision,
                    attempts_total = plane.provider_refresh_status().attempts_total,
                    successes_total = plane.provider_refresh_status().successes_total,
                    "provider refresh completed"
                );
            }
            Err(error) => {
                let consecutive_failures = plane.provider_refresh_state.record_failure();
                let interval = plan.interval.unwrap_or(RULESET_REFRESH_INTERVAL);
                let backoff = retry_backoff(interval, consecutive_failures);
                retry_delay = Some(backoff);
                plane.events.publish(
                    "provider.refresh-failed",
                    serde_json::json!({
                        "error": format!("{error:#}"),
                        "consecutive_failures": consecutive_failures,
                        "backoff_seconds": backoff.as_secs(),
                    }),
                );
                error!(
                    error = %error,
                    consecutive_failures,
                    backoff_seconds = backoff.as_secs(),
                    "provider refresh failed; keeping active snapshot"
                );
            }
        }
    }
}

/// Maintain fixed-schedule Smart probes and coalesce automatic group state writes.
const GROUP_RUNTIME_PERSIST_INTERVAL: Duration = Duration::from_secs(30);

fn group_runtime_persist_due(
    persisted: Option<(usize, u64)>,
    current: (usize, u64),
    since_last_attempt: Option<Duration>,
) -> bool {
    persisted != Some(current)
        && since_last_attempt.is_none_or(|elapsed| elapsed >= GROUP_RUNTIME_PERSIST_INTERVAL)
}

pub(crate) async fn run_group_runtime_scheduler(plane: Arc<ControlPlane>) {
    const TICK: Duration = Duration::from_secs(1);
    let mut interval = tokio::time::interval(TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut persisted = None;
    let mut last_attempt = None;
    loop {
        interval.tick().await;
        let snapshot = plane.state.load_full();
        let engine_identity = Arc::as_ptr(&snapshot.engine) as usize;
        snapshot
            .engine
            .schedule_smart_probes(Some(Arc::clone(&snapshot.dns)))
            .await;
        let revision = snapshot.engine.group_runtime_revision();
        let current = (engine_identity, revision);
        if !group_runtime_persist_due(
            persisted,
            current,
            last_attempt.map(|attempt: tokio::time::Instant| attempt.elapsed()),
        ) {
            continue;
        }
        last_attempt = Some(tokio::time::Instant::now());
        let stores = plane.current_stores();
        match stores
            .group_runtime
            .replace(snapshot.engine.group_runtime_state().await)
            .await
        {
            Ok(()) => persisted = Some(current),
            Err(error) => {
                warn!(%error, "persist group runtime state failed; keeping in-memory history")
            }
        }
    }
}

fn bind_script_runtime(
    snap: &RuntimeSnapshot,
    events: &Arc<crate::runtime::control::events::RuntimeEventLog>,
    control_plane: Option<Weak<ControlPlane>>,
) {
    snap.scripts.attach(
        Arc::clone(&snap.router),
        Arc::clone(&snap.engine),
        Arc::clone(&snap.dns),
        Arc::clone(&snap.geoip),
        Arc::clone(events),
        control_plane,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn load_snapshot(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    gateway_config: Option<&GatewayRuntimeConfig>,
    listener_security: &ListenerSecurityConfig,
    mtproto_port: Option<u16>,
    disable_skip_proxy: bool,
    transparent_hijack_port: Option<u16>,
    runtime_metrics: &Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<Arc<RuntimeSnapshot>> {
    load_snapshot_at_revision(
        profile_path,
        selects,
        1,
        &stores.selection,
        &stores.group_runtime,
        &stores.fake_ip,
        &stores.device,
        directories,
        SnapshotLoadOptions {
            gateway_config,
            listener_security: Some(listener_security),
            candidate_listener_security: None,
            mtproto_port,
            disable_skip_proxy,
            transparent_hijack_port,
            allow_stale_on_error: true,
            force_provider_refresh: false,
            policy_path_cache_only: true,
            remote_cache_only: false,
            remote_cache_writes: true,
            require_complete_policy_paths: false,
            activate_runtime_state: true,
            activate_selection_state: true,
            remote_policy: None,
            reuse_geoip: None,
            installed_modules_dir: None,
            runtime_metrics,
        },
    )
    .await
}

#[derive(Clone, Copy)]
struct SnapshotLoadOptions<'a> {
    gateway_config: Option<&'a GatewayRuntimeConfig>,
    listener_security: Option<&'a ListenerSecurityConfig>,
    candidate_listener_security: Option<&'a ListenerSecurityConfig>,
    mtproto_port: Option<u16>,
    disable_skip_proxy: bool,
    transparent_hijack_port: Option<u16>,
    allow_stale_on_error: bool,
    force_provider_refresh: bool,
    policy_path_cache_only: bool,
    remote_cache_only: bool,
    remote_cache_writes: bool,
    require_complete_policy_paths: bool,
    activate_runtime_state: bool,
    activate_selection_state: bool,
    remote_policy: Option<&'a RuntimeSnapshot>,
    reuse_geoip: Option<&'a Arc<GeoDb>>,
    installed_modules_dir: Option<&'a Path>,
    runtime_metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
}

#[allow(clippy::too_many_arguments)]
async fn load_snapshot_at_revision(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    revision: u64,
    selection_store: &SelectionStore,
    group_runtime_store: &GroupRuntimeStore,
    fake_ip_store: &Arc<FakeIpStore>,
    device_store: &DeviceStore,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
) -> Result<Arc<RuntimeSnapshot>> {
    let fetch_policy = options.remote_policy.map_or_else(
        crate::runtime::provider::remote_cache::RemoteFetchPolicy::default,
        |snapshot| {
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
                Arc::clone(&snapshot.router),
                Arc::clone(&snapshot.engine),
                Arc::clone(&snapshot.geoip),
            )
        },
    );
    let installed_dir = options
        .installed_modules_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| directories.state_dir.join("modules"));
    let profile = crate::runtime::provider::remote_include::load_profile_with_cache_mode(
        profile_path,
        &ParseOptions {
            expand_includes: true,
            ..Default::default()
        },
        &directories.cache_dir,
        options.remote_cache_only,
        options.remote_cache_writes,
        &fetch_policy,
        Some(installed_dir.as_path()),
    )
    .await
    .with_context(|| format!("load {}", profile_path.display()))?;

    if options.activate_runtime_state
        && let Some(error) = device_store.take_load_warning()
    {
        warn!(%error, "device override state is invalid; using profile mappings only");
    }
    let device_overrides = device_store.snapshot().await;
    let devices = crate::runtime::device::DeviceRegistry::new(
        crate::profile::parse_devices(&profile).context("parse [Device]")?,
        &device_overrides,
    )
    .context("build effective device mappings")?;

    let mut general = GeneralSettings::from_profile(&profile);
    general.skip_proxy_enabled = !options.disable_skip_proxy;
    // Keep this gate ahead of gateway activation and the DNS hijack spawn below:
    // an unsafe or invalid public listener must leave network/capture state untouched.
    for listener_security in [
        options.listener_security,
        options.candidate_listener_security,
    ]
    .into_iter()
    .flatten()
    {
        listener_security
            .validate(&profile, general.proxy_restricted_to_lan)
            .context("validate listener security")?;
    }
    if let Some(candidate) = options.candidate_listener_security {
        let candidate = candidate.plan(&profile);
        if candidate.api_tls
            && let Some(address) = candidate.api_addr()
        {
            crate::runtime::control::tls::control_tls_config(&profile, address)
                .context("validate candidate control API TLS")?;
        }
    }
    let control_tls = match options.remote_policy {
        Some(snapshot) => snapshot.control_tls.clone(),
        None => {
            let plan = options
                .listener_security
                .context("initial snapshot is missing listener security")?
                .plan(&profile);
            match (plan.api_tls, plan.api_addr()) {
                (true, Some(address)) => {
                    crate::runtime::control::tls::control_tls_config(&profile, address)
                        .context("configure control API TLS")?
                }
                (true, None) => None,
                (false, _) => None,
            }
        }
    };

    let gateway = options
        .gateway_config
        .map(|config| GatewayRuntimePolicy::activate(&profile, config).map(Arc::new))
        .transpose()
        .context("activate Linux gateway policy")?;
    let base_dir = profile_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut table = PolicyTable::from_profile(&profile)?;
    let load_opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.clone(),
        cache_dir: directories.cache_dir.join("policy-path"),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        cache_only: options.policy_path_cache_only,
        ..Default::default()
    };
    let report = table
        .load_policy_paths_with_policy(&profile, load_opts, &fetch_policy)
        .await
        .context("load policy-path")?;
    for e in &report.errors {
        error!(%e, "policy-path error");
    }
    if let Err(error) = ensure_policy_paths_complete(&table, &report) {
        if options.require_complete_policy_paths {
            return Err(error);
        }
        warn!(
            error = %error,
            "policy-path unavailable; activating snapshot with DIRECT-substituted empty groups"
        );
    }

    let engine = PolicyEngine::with_runtime_context(
        table,
        crate::runtime::outbound::DialOptions {
            ipv6: general.ipv6,
            read_etc_hosts: general.read_etc_hosts,
            interface: options
                .gateway_config
                .and_then(GatewayRuntimeConfig::outbound_interface),
            ..Default::default()
        },
        Arc::clone(options.runtime_metrics),
        directories.clone(),
    );
    if options.activate_runtime_state {
        if let Some(error) = group_runtime_store.take_load_warning() {
            warn!(%error, "group runtime state ignored; starting with empty automatic history");
        }
        let persisted = group_runtime_store.snapshot().await;
        engine.restore_group_runtime_state(&persisted).await;
    }

    let remote_opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        cache_dir: directories.cache_dir.clone(),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        cache_only: options.remote_cache_only,
        cache_writes: options.remote_cache_writes,
        ..Default::default()
    };
    let ruleset_opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        // Normal activation uses an existing ruleset cache immediately. The
        // provider scheduler owns revalidation; cold caches and explicit
        // refreshes still fetch before activation.
        prefer_stale_cache: options.allow_stale_on_error
            && !options.force_provider_refresh
            && !options.remote_cache_only,
        ..remote_opts.clone()
    };
    let (router, ruleset_texts, rulesets_loaded) = Router::from_profile_async_with_resources(
        &profile,
        base_dir.clone(),
        ruleset_opts,
        RULESET_REFRESH_INTERVAL,
        &fetch_policy,
    )
    .await
    .context("load rulesets")?;
    let router = Arc::new(router);
    info!(rulesets_loaded, "remote ruleset load finished");
    let provider_refresh =
        ProviderRefreshPlan::from_profile(&profile, engine.table(), &directories.cache_dir);
    let testing = crate::profile::TestingConfig::from_profile(&profile)
        .context("load [Testing] throughput settings")?;

    let geoip = match options.reuse_geoip {
        Some(geoip) => Arc::clone(geoip),
        None => {
            geoip::load_geoip(
                general.geoip_maxmind_url.as_deref(),
                general.disable_geoip_db_auto_update,
                &directories.cache_dir,
                &fetch_policy,
            )
            .await
        }
    };
    engine.attach_runtime_router(&router, &geoip);

    let dns_cfg = DnsConfig::from_general(&profile, &general)
        .with_host_set_mappings(&profile, base_dir, &ruleset_texts)
        .context("load [Host] rule-set bindings")?;
    let dns = if options.activate_runtime_state {
        DnsResolver::new_persistent_with_outbound(
            dns_cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&geoip),
            Arc::clone(fake_ip_store),
        )
        .await
    } else {
        DnsResolver::new_with_outbound(
            dns_cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&geoip),
        )
    };
    if options.activate_runtime_state {
        engine.warm_dynamic_policy_routes(Arc::clone(&dns)).await;
    }
    // Apply and persist selections only after every fallible snapshot dependency
    // has loaded, so a failed reload cannot mutate the state used by the next one.
    let selection_warnings = if options.activate_selection_state {
        apply_group_selections(&engine, selection_store, selects).await
    } else {
        Vec::new()
    };

    let mtproto = match crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
        &profile,
        options.mtproto_port,
    ) {
        Ok(Some(cfg)) => {
            info!(
                interface = %cfg.interface,
                port = cfg.port,
                ipv6 = cfg.ipv6,
                secret_chars = cfg.secret_hex.len(),
                dc_config_url = %cfg.dc_config_url,
                "[MTProto] configured"
            );
            // Cache + bundled snapshot always. Live runtime attaches policy so
            // DC updates follow profile rules (Surge SGHTTPClient path).
            let policy = options
                .activate_runtime_state
                .then(|| (Arc::clone(&router), Arc::clone(&engine), Arc::clone(&geoip)));
            Some(
                crate::runtime::inbound::mtproto::MtprotoRuntime::load(
                    cfg,
                    &directories.cache_dir,
                    policy,
                )
                .await,
            )
        }
        Ok(None) => None,
        Err(error) => {
            return Err(error).context("parse [MTProto]");
        }
    };
    let port_forwarding: Arc<[_]> = crate::profile::parse_port_forwarding(&profile)?.into();
    let http_inspect = crate::runtime::http_inspect::HttpInspectConfig::from_profile(
        &profile,
        profile_path.parent().unwrap_or_else(|| Path::new(".")),
        &remote_opts,
        &fetch_policy,
    )
    .await
    .context("load [Map Local]")?;
    let scripts = crate::runtime::script::ScriptRuntime::load(
        &profile,
        profile_path.parent().unwrap_or_else(|| Path::new(".")),
        crate::runtime::script::ScriptStore::open(&directories.state_dir)?,
        &remote_opts,
        &fetch_policy,
        revision,
    )
    .await
    .context("load [Script]")?;
    router.attach_scripts(Arc::clone(&scripts));
    scripts.attach(
        Arc::clone(&router),
        Arc::clone(&engine),
        Arc::clone(&dns),
        Arc::clone(&geoip),
        crate::runtime::control::events::RuntimeEventLog::new(256),
        None,
    );

    let loaded_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Bind hijack-dns only after every fallible snapshot dependency has
    // loaded. Reusable sockets let the candidate overlap the active snapshot
    // until the atomic swap aborts the previous listeners.
    let hijack = if options.activate_runtime_state {
        crate::runtime::dns::spawn_hijack_servers(Arc::clone(&dns), options.transparent_hijack_port)
    } else {
        HijackServers::empty()
    };

    Ok(Arc::new(RuntimeSnapshot {
        revision,
        profile: Arc::new(profile),
        general: Arc::new(general),
        router,
        engine,
        dns,
        geoip,
        process_metadata: options.remote_policy.map_or_else(
            || Arc::new(crate::runtime::process::ProcessMetadataResolver::default()),
            |snapshot| Arc::clone(&snapshot.process_metadata),
        ),
        client_metadata: options.remote_policy.map_or_else(
            || Arc::new(crate::runtime::client_metadata::ClientMetadataResolver::default()),
            |snapshot| Arc::clone(&snapshot.client_metadata),
        ),
        devices,
        gateway,
        profile_path: profile_path.to_path_buf(),
        loaded_at_unix,
        hijack,
        mtproto,
        port_forwarding,
        control_tls,
        selection_warnings,
        provider_refresh,
        testing,
        http_inspect,
        scripts,
    }))
}

async fn apply_group_selections(
    engine: &Arc<PolicyEngine>,
    selection_store: &SelectionStore,
    startup_selects: Vec<(String, String)>,
) -> Vec<SelectionWarning> {
    let mut warnings = Vec::new();
    if let Some(detail) = selection_store.take_load_warning() {
        warnings.push(SelectionWarning {
            source: "state-file",
            group: None,
            member: None,
            detail,
        });
    }

    let persisted = selection_store.snapshot().await;
    let mut valid = BTreeMap::new();
    for (group, member) in &persisted {
        match engine.select_member(group, member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "persisted",
                group: Some(group.clone()),
                member: Some(member.clone()),
                detail: error.to_string(),
            }),
        }
    }

    for (group, member) in startup_selects {
        match engine.select_member(&group, &member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "cli",
                group: Some(group),
                member: Some(member),
                detail: error.to_string(),
            }),
        }
    }

    if valid != persisted
        && let Err(error) = selection_store.replace(valid).await
    {
        warnings.push(SelectionWarning {
            source: "state-write",
            group: None,
            member: None,
            detail: error.to_string(),
        });
    }
    warnings
}

pub(crate) fn log_selection_warnings(snapshot: &RuntimeSnapshot) {
    log_selection_warning_entries(&snapshot.selection_warnings);
}

fn log_selection_warning_entries(warnings: &[SelectionWarning]) {
    for warning in warnings {
        warn!(
            source = warning.source,
            group = warning.group.as_deref().unwrap_or(""),
            member = warning.member.as_deref().unwrap_or(""),
            error = %warning.detail,
            "group selection state ignored; using profile fallback"
        );
    }
}

fn ensure_policy_paths_complete(_table: &PolicyTable, report: &PolicyPathReport) -> Result<()> {
    if !report.errors.is_empty() {
        bail!(
            "policy-path loading failed with {} error(s): {}",
            report.errors.len(),
            report.errors.join("; ")
        );
    }
    Ok(())
}

/// Extended control API.
const MAX_CONTROL_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 1024 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONTROL_EVENT_LIMIT: usize = 200;
const MAX_CONTROL_EVENT_LIMIT: usize = 1_000;
const DEFAULT_GROUP_TEST_TASK_LIMIT: usize = 20;
const MAX_GROUP_TEST_TASK_LIMIT: usize = 100;

#[derive(Clone)]
struct ControlApiState {
    plane: Arc<ControlPlane>,
    password: Option<Arc<str>>,
    web_dashboard: bool,
    require_local_host: bool,
}

pub async fn serve_control_api(
    plane: Arc<ControlPlane>,
    addr: std::net::SocketAddr,
    password: Option<String>,
    web_dashboard: bool,
    connection_permits: Arc<Semaphore>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<()> {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(addr).await?;
    let require_local_host = password.is_none();
    let state = ControlApiState {
        plane,
        password: password.map(Arc::from),
        web_dashboard,
        require_local_host,
    };
    let app = control_router(state.clone());
    let max_connections = connection_permits.available_permits();
    info!(
        %addr,
        auth = state.password.is_some(),
        tls = tls.is_some(),
        web_dashboard,
        max_connections,
        "spike control API listening"
    );
    loop {
        let (socket, _) = listener.accept().await?;
        if let Some(tls) = tls.as_ref() {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(tls));
            let app = app.clone();
            let permits = Arc::clone(&connection_permits);
            tokio::spawn(async move {
                let permit = match permits.try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => return,
                };
                match tokio::time::timeout(CONTROL_READ_TIMEOUT, acceptor.accept(socket)).await {
                    Ok(Ok(socket)) => {
                        serve_control_connection_with_permit(socket, &app, permit).await
                    }
                    Ok(Err(error)) => tracing::debug!(%error, "control API TLS handshake failed"),
                    Err(_) => tracing::debug!("control API TLS handshake timed out"),
                }
            });
        } else {
            serve_control_connection(socket, &app, &connection_permits).await;
        }
    }
}

#[cfg(unix)]
pub async fn serve_control_api_unix(
    plane: Arc<ControlPlane>,
    listener: crate::runtime::control::socket::ControlUnixListener,
    path: std::path::PathBuf,
    mode: u32,
    password: Option<String>,
    web_dashboard: bool,
    connection_permits: Arc<Semaphore>,
) -> Result<()> {
    let state = ControlApiState {
        plane,
        password: password.map(Arc::from),
        web_dashboard,
        require_local_host: false,
    };
    let app = control_router(state.clone());
    let max_connections = connection_permits.available_permits();
    info!(
        path = %path.display(),
        mode = %format_args!("{mode:04o}"),
        auth = state.password.is_some(),
        web_dashboard,
        max_connections,
        "spike control API listening on Unix socket"
    );
    loop {
        let (socket, _) = listener.accept().await?;
        serve_control_connection(socket, &app, &connection_permits).await;
    }
}

async fn serve_control_connection<Socket>(
    mut socket: Socket,
    app: &AxumRouter,
    connection_permits: &Arc<Semaphore>,
) where
    Socket: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let permit = match Arc::clone(connection_permits).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let _ = socket
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\nConnection: close\r\n\r\ncontrol API is busy",
                )
                .await;
            return;
        }
    };
    serve_control_connection_with_permit(socket, app, permit).await;
}

async fn serve_control_connection_with_permit<Socket>(
    socket: Socket,
    app: &AxumRouter,
    permit: tokio::sync::OwnedSemaphorePermit,
) where
    Socket: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = app
        .clone()
        .map_request(|request: hyper::Request<hyper::body::Incoming>| request.map(Body::new));
    tokio::spawn(async move {
        let _permit = permit;
        let io = hyper_util::rt::TokioIo::new(socket);
        let service = hyper_util::service::TowerToHyperService::new(service);
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .half_close(true)
            .keep_alive(false)
            .max_buf_size(MAX_CONTROL_HEADER_BYTES)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(CONTROL_READ_TIMEOUT);
        if let Err(error) = builder.serve_connection(io, service).await {
            tracing::debug!(%error, "control API connection closed");
        }
    });
}

fn native_control_routes() -> AxumRouter<ControlApiState> {
    AxumRouter::new()
        .route("/health", get(control_health))
        .route("/api", get(control_api_info))
        .route("/ready", get(control_readiness))
        .route("/status", get(control_status))
        .route("/policies", get(control_policies))
        .route("/policies/test", post(control_policies_test))
        .route("/outbound", get(control_outbound).put(control_outbound_set))
        .route("/connections", get(control_connections))
        .route("/connections/{id}", delete(control_connection_kill))
        .route("/devices", get(control_devices))
        .route(
            "/devices/{mac}",
            put(control_device_set).delete(control_device_clear),
        )
        .route("/events", get(control_events))
        .route("/events/stream", get(control_event_stream))
        .route("/groups", get(control_groups))
        .route("/groups/test", post(control_group_test))
        .route(
            "/groups/{name}/select",
            put(control_group_select).delete(control_group_clear_selection),
        )
        .route(
            "/group-tests",
            get(control_group_test_tasks).post(control_group_test_start),
        )
        .route(
            "/group-tests/{id}",
            get(control_group_test_task).delete(control_group_test_cancel),
        )
        .route(
            "/throughput-tests",
            get(control_throughput_test_tasks).post(control_throughput_test_start),
        )
        .route(
            "/throughput-tests/{id}",
            get(control_throughput_test_task).delete(control_throughput_test_cancel),
        )
        .route("/dns/query", post(control_dns_query))
        .route("/dns/flush", post(control_dns_flush))
        .route("/dns/cache", get(control_dns_cache))
        .route("/dns/delay", post(control_dns_delay))
        .route("/reload", post(control_reload).put(control_reload))
        .route("/profiles", get(control_profiles))
        .route("/profiles/current", get(control_profiles_current))
        .route("/profiles/check", post(control_profiles_check))
        .route("/profiles/switch", post(control_profiles_switch))
        .route("/reload/preview", post(control_reload_preview))
        .route("/select", post(control_select).delete(control_clear_select))
        .route("/logs", get(control_logs))
        .route("/logs/stream", get(control_log_stream))
        .route("/metrics", get(control_metrics_prometheus))
        .route("/metrics.json", get(control_metrics_json))
        .route("/providers", get(control_providers))
        .route("/providers/refresh", post(control_provider_refresh))
        .route("/provider-refreshes", post(control_provider_refresh_start))
        .route(
            "/provider-refreshes/{id}",
            get(control_provider_refresh_task),
        )
        .route("/rules/match", get(control_rule_match))
        .route("/rules/explain", post(control_route_explain))
        .route("/scripts", get(control_scripts))
        .route("/scripts/evaluate", post(control_script_evaluate))
        .route("/scripts/cron/evaluate", post(control_script_cron_evaluate))
        .route(
            "/modules",
            get(control_modules).post(control_modules_update),
        )
}

fn surge_compat_routes() -> AxumRouter<ControlApiState> {
    fn routes_at(prefix: &'static str) -> AxumRouter<ControlApiState> {
        AxumRouter::new()
            .route(
                &format!("{prefix}/features/{{name}}"),
                get(spike_feature).post(spike_feature_set),
            )
            .route(
                &format!("{prefix}/outbound"),
                get(spike_outbound).post(spike_outbound_set),
            )
            .route(
                &format!("{prefix}/outbound/global"),
                get(spike_outbound_global).post(spike_outbound_global_set),
            )
            .route(&format!("{prefix}/policies"), get(spike_policies))
            .route(
                &format!("{prefix}/policies/detail"),
                get(surge_policy_detail),
            )
            .route(
                &format!("{prefix}/policies/test"),
                post(control_policies_test),
            )
            .route(&format!("{prefix}/policy_groups"), get(spike_policy_groups))
            .route(
                &format!("{prefix}/policy_groups/test_results"),
                get(surge_policy_group_test_results),
            )
            .route(
                &format!("{prefix}/policy_groups/select"),
                get(spike_policy_group_select).post(spike_policy_group_select_set),
            )
            .route(
                &format!("{prefix}/policy_groups/test"),
                post(surge_policy_group_test),
            )
            .route(
                &format!("{prefix}/requests/recent"),
                get(surge_requests_recent),
            )
            .route(
                &format!("{prefix}/requests/active"),
                get(surge_requests_active),
            )
            .route(
                &format!("{prefix}/requests/kill"),
                post(surge_requests_kill),
            )
            .route(
                &format!("{prefix}/profiles/current"),
                get(control_profiles_current),
            )
            .route(&format!("{prefix}/profiles"), get(control_profiles))
            .route(
                &format!("{prefix}/profiles/switch"),
                post(control_profiles_switch),
            )
            .route(
                &format!("{prefix}/profiles/check"),
                post(control_profiles_check),
            )
            .route(&format!("{prefix}/profiles/reload"), post(control_reload))
            .route(&format!("{prefix}/dns/flush"), post(control_dns_flush))
            .route(&format!("{prefix}/dns"), get(control_dns_cache))
            .route(&format!("{prefix}/test/dns_delay"), post(control_dns_delay))
            .route(
                &format!("{prefix}/modules"),
                get(control_modules).post(control_modules_update),
            )
            .route(&format!("{prefix}/scripting"), get(control_scripts))
            .route(
                &format!("{prefix}/scripting/evaluate"),
                post(control_script_evaluate),
            )
            .route(
                &format!("{prefix}/scripting/cron/evaluate"),
                post(control_script_cron_evaluate),
            )
            .route(
                &format!("{prefix}/devices"),
                get(surge_unsupported).post(surge_unsupported),
            )
            .route(
                &format!("{prefix}/resources/devices-icon"),
                get(surge_unsupported),
            )
            .route(&format!("{prefix}/stop"), post(surge_unsupported))
            .route(&format!("{prefix}/events"), get(surge_events))
            .route(&format!("{prefix}/rules"), get(surge_rules))
            .route(&format!("{prefix}/traffic"), get(surge_traffic))
            .route(&format!("{prefix}/log/level"), post(surge_log_level))
            .route(&format!("{prefix}/mitm/ca"), get(surge_unsupported))
    }

    routes_at("").merge(routes_at("/v1"))
}

fn control_router(state: ControlApiState) -> AxumRouter {
    AxumRouter::new()
        .route("/", get(control_root))
        .route("/health", get(control_health))
        .merge(surge_compat_routes())
        .nest("/spike", native_control_routes())
        // Embedded spike-web SPA assets (`http-api-web-dashboard` only).
        .route("/assets/{path}", get(control_ui_asset))
        .fallback(control_not_found)
        .layer(RequestBodyLimitLayer::new(MAX_CONTROL_BODY_BYTES))
        .layer(RequestBodyTimeoutLayer::new(CONTROL_READ_TIMEOUT))
        .layer(middleware::from_fn_with_state(state.clone(), control_guard))
        .layer(control_cors()) // Outermost: CORS preflights short-circuit before `control_guard`.
        .with_state(state)
}

/// Permissive CORS for browser dashboards calling the control API directly
/// (Zashboard-style). The control password is the credential; the wildcard
/// origin follows the Clash/mihomo external-controller convention.
///
/// `AUTHORIZATION` must be listed explicitly: it is a CORS non-wildcard
/// request header, so `Access-Control-Allow-Headers: *` would not match it.
/// This layer sits outside `control_guard` so unauthenticated OPTIONS
/// preflights are short-circuited by tower-http before the auth check, while
/// 401s and every other response (including SSE) still carry the CORS
/// headers on the way out.
fn control_cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("x-key"),
            HeaderName::from_static(client::CONTROL_API_VERSION_HEADER),
        ])
        .expose_headers([HeaderName::from_static(client::CONTROL_API_VERSION_HEADER)])
        .max_age(Duration::from_secs(3600))
}

async fn control_guard(
    State(state): State<ControlApiState>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(value) = request.headers().get(client::CONTROL_API_VERSION_HEADER) {
        let version = match value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
        {
            Some(version) => version,
            None => {
                return control_response(control_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "schema_version": client::CONTROL_API_INFO_SCHEMA_VERSION,
                        "ok": false,
                        "error": "invalid control API version header",
                        "api_version": client::CONTROL_API_VERSION,
                        "minimum_supported_api_version": client::CONTROL_API_MIN_VERSION,
                    }),
                ));
            }
        };
        if !(client::CONTROL_API_MIN_VERSION..=client::CONTROL_API_VERSION).contains(&version) {
            return control_response(control_json(
                StatusCode::UPGRADE_REQUIRED,
                serde_json::json!({
                    "schema_version": client::CONTROL_API_INFO_SCHEMA_VERSION,
                    "ok": false,
                    "error": "unsupported control API version",
                    "api_version": client::CONTROL_API_VERSION,
                    "minimum_supported_api_version": client::CONTROL_API_MIN_VERSION,
                }),
            ));
        }
    }
    if state.require_local_host {
        let local_host = request
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_local_control_host);
        if !local_host {
            return control_error(
                StatusCode::MISDIRECTED_REQUEST,
                "control API Host must be localhost or a loopback address",
            );
        }
    }
    if request
        .headers()
        .contains_key(axum::http::header::TRANSFER_ENCODING)
    {
        return control_error(
            StatusCode::BAD_REQUEST,
            "Transfer-Encoding is not supported",
        );
    }
    if let Some(password) = state.password.as_deref() {
        // The SPA shell and its static assets are browsable without auth (a
        // browser navigation cannot carry an Authorization header); every API
        // call inside the page still does. The connection secret is entered in
        // the UI and stored in localStorage, matching the spike-web design.
        let is_ui_request = state.web_dashboard
            && request.method() == Method::GET
            && (request.uri().path() == "/" || request.uri().path().starts_with("/assets/"));
        if !is_ui_request {
            let authorized = control_request_authorized(&request, password);
            if !authorized {
                let mut response = StatusCode::UNAUTHORIZED.into_response();
                response.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"spike\""),
                );
                return control_response(response);
            }
        }
    }

    control_response(next.run(request).await)
}

fn is_local_control_host(value: &str) -> bool {
    let Ok(authority) = value.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn control_request_authorized(request: &Request, password: &str) -> bool {
    request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| crate::runtime::stats::api_authorized_value_pub(value, password))
        || request
            .headers()
            .get(HeaderName::from_static("x-key"))
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                crate::runtime::stats::api_key_authorized_value_pub(value, password)
            })
        || (matches!(
            request.uri().path(),
            "/spike/events/stream" | "/spike/logs/stream"
        ) && request
            .uri()
            .query()
            .and_then(|query| query_param(query, "x-key").or_else(|| query_param(query, "X-Key")))
            .is_some_and(|value| {
                crate::runtime::stats::api_key_authorized_value_pub(value, password)
            }))
}

fn control_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        HeaderName::from_static(client::CONTROL_API_VERSION_HEADER),
        HeaderValue::from_static("1"),
    );
    let streaming = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if !streaming {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

async fn control_api_info() -> Json<client::ControlApiInfo> {
    Json(client::ControlApiInfo::current())
}

fn control_json<T: Serialize>(status: StatusCode, value: T) -> Response {
    (status, Json(value)).into_response()
}

fn control_error(status: StatusCode, error: impl Into<String>) -> Response {
    control_json(status, control_error_value(error))
}

fn control_error_value(error: impl Into<String>) -> Value {
    serde_json::json!({ "ok": false, "error": error.into() })
}

fn reload_activation_failure(cause: anyhow::Error, rollback: Vec<anyhow::Error>) -> anyhow::Error {
    if rollback.is_empty() {
        return cause;
    }
    let rollback = rollback
        .into_iter()
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>()
        .join("; ");
    anyhow::anyhow!("{cause:#}; reload activation rollback failed: {rollback}")
}

fn surge_unsupported_value(error: impl Into<String>) -> Value {
    serde_json::json!({
        "ok": false,
        "unsupported": true,
        "error": error.into(),
    })
}

fn parse_json_value(body: &[u8]) -> std::result::Result<serde_json::Value, &'static str> {
    serde_json::from_slice(body).map_err(|_| "invalid JSON body")
}

fn split_http_api_path(path: &str) -> (&str, Option<&str>) {
    match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    }
}

fn normalize_surge_http_api_route(route: &str) -> &str {
    route
        .strip_prefix("/v1")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
        .unwrap_or(route)
}

fn parse_http_api_query(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or_default()
        .split('&')
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            Some((decode_query_component(key), decode_query_component(value)))
        })
        .collect()
}

fn decode_query_component(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push(((high << 4) | low) as u8);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http_api_param(body: &Value, query: &BTreeMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .cloned()
        .or_else(|| body.get(key)?.as_str().map(str::to_owned))
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|part| {
        let (candidate, value) = part.split_once('=')?;
        (candidate == key).then_some(value)
    })
}

fn parse_member_body(body: &[u8]) -> Option<String> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(member) = value.get("member").and_then(|value| value.as_str())
    {
        return Some(member.to_string());
    }
    std::str::from_utf8(body)
        .ok()
        .map(str::trim)
        .filter(|body| !body.is_empty() && !body.starts_with('{'))
        .map(ToOwned::to_owned)
}

fn parse_retest_active(value: &Value) -> Result<bool, &'static str> {
    match value.get("retest_active") {
        None => Ok(true),
        Some(Value::Bool(retest_active)) => Ok(*retest_active),
        Some(_) => Err("retest_active must be a boolean"),
    }
}

async fn control_root(State(state): State<ControlApiState>) -> Response {
    if state.web_dashboard {
        crate::embedded::ui::serve_index()
    } else {
        control_status(State(state)).await
    }
}

/// Embedded SPA build assets (`/assets/{name}`), dashboard enabled only.
async fn control_ui_asset(
    AxumPath(name): AxumPath<String>,
    State(state): State<ControlApiState>,
) -> Response {
    if !state.web_dashboard {
        return control_not_found().await;
    }
    match crate::embedded::ui::serve_asset(&name) {
        Some(response) => response,
        None => control_not_found().await,
    }
}

async fn control_health() -> Response {
    control_json(StatusCode::OK, serde_json::json!({ "ok": true }))
}

async fn control_readiness(State(state): State<ControlApiState>) -> Response {
    let readiness = state.plane.readiness();
    let status = if readiness.ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    control_json(status, readiness)
}

async fn control_status(State(state): State<ControlApiState>) -> Response {
    let snap = state.plane.current();
    let status = crate::runtime::ControlStatus {
        schema_version: crate::runtime::CONTROL_STATUS_SCHEMA_VERSION,
        ok: true,
        revision: Some(snap.revision),
        profile: snap.profile_path.display().to_string(),
        loaded_at_unix: snap.loaded_at_unix,
        groups: snap.engine.table().groups.len(),
        leaves: snap.engine.table().leaves.len(),
        rules: snap.router.rule_count(),
        geoip_loaded: snap.geoip.loaded(),
        dns_servers: snap
            .dns
            .config()
            .servers
            .iter()
            .map(ToString::to_string)
            .collect(),
        listeners: state.plane.listeners(),
        gateway: snap.gateway.as_ref().map(|gateway| gateway.plan().clone()),
        provider_refresh: Some(state.plane.provider_refresh_status()),
        network_change: Some(state.plane.network_change_status()),
        outbound: Some(state.plane.outbound()),
    };
    control_json(StatusCode::OK, status)
}

async fn control_devices(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.devices())
}

async fn control_device_set(
    AxumPath(mac): AxumPath<String>,
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let name = match parse_json_value(&body).ok().and_then(|value| {
        value
            .get("name")
            .and_then(|name| name.as_str())
            .map(str::to_owned)
    }) {
        Some(name) => name,
        None => return control_error(StatusCode::BAD_REQUEST, "device name is required"),
    };
    match state.plane.set_device(&mac, &name).await {
        Ok(devices) => control_json(StatusCode::OK, devices),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_device_clear(
    AxumPath(mac): AxumPath<String>,
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.clear_device(&mac).await {
        Ok(devices) => control_json(StatusCode::OK, devices),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_scripts(State(state): State<ControlApiState>) -> Response {
    let snap = state.plane.current();
    let scripts: Vec<_> = snap
        .scripts
        .definitions()
        .iter()
        .map(|script| {
            serde_json::json!({
                "name": script.name,
                "type": script.kind.as_str(),
                "timeout_ms": script.timeout.as_millis(),
                "cronexp": script.cronexp,
                "event_name": script.event_name,
            })
        })
        .collect();
    control_json(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "revision": snap.revision,
            "scripts": scripts,
        }),
    )
}

async fn control_script_evaluate(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid script evaluate JSON"),
    };
    match state.plane.evaluate_http_api_script(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_script_cron_evaluate(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid cron evaluate JSON"),
    };
    match state.plane.evaluate_cron_script_by_name(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_outbound(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.outbound())
}

async fn control_policies_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid policy test JSON"),
    };
    match state.plane.test_policies_http_api(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_policies().await)
}

async fn control_outbound_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlOutboundRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid outbound mode JSON"),
    };
    match state.plane.set_outbound(request).await {
        Ok(outbound) => control_json(StatusCode::OK, outbound),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_metrics_json(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.metrics().await)
}

async fn control_metrics_prometheus(State(state): State<ControlApiState>) -> Response {
    let metrics = state.plane.metrics().await;
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        prometheus_metrics(&metrics),
    )
        .into_response()
}

fn prometheus_metrics(metrics: &crate::runtime::ControlMetrics) -> String {
    let mut output = format!(
        concat!(
            "# HELP spike_build_info Spike build information.\n",
            "# TYPE spike_build_info gauge\n",
            "spike_build_info{{version=\"{}\"}} 1\n",
            "# HELP spike_runtime_uptime_seconds Seconds since the runtime control plane started.\n",
            "# TYPE spike_runtime_uptime_seconds gauge\n",
            "spike_runtime_uptime_seconds {}\n",
            "# HELP spike_runtime_started_at_seconds Unix timestamp when the runtime control plane started.\n",
            "# TYPE spike_runtime_started_at_seconds gauge\n",
            "spike_runtime_started_at_seconds {}\n",
            "# HELP spike_runtime_revision Active runtime snapshot revision.\n",
            "# TYPE spike_runtime_revision gauge\n",
            "spike_runtime_revision {}\n",
            "# HELP spike_connections_active Current live data-plane connections.\n",
            "# TYPE spike_connections_active gauge\n",
            "spike_connections_active {}\n",
            "# HELP spike_connections_started_total Data-plane connections started.\n",
            "# TYPE spike_connections_started_total counter\n",
            "spike_connections_started_total {}\n",
            "# HELP spike_connections_finished_total Data-plane connections finished.\n",
            "# TYPE spike_connections_finished_total counter\n",
            "spike_connections_finished_total {}\n",
            "# HELP spike_connections_succeeded_total Successful data-plane connections.\n",
            "# TYPE spike_connections_succeeded_total counter\n",
            "spike_connections_succeeded_total {}\n",
            "# HELP spike_connections_failed_total Failed data-plane connections.\n",
            "# TYPE spike_connections_failed_total counter\n",
            "spike_connections_failed_total {}\n",
            "# HELP spike_connections_idle_timeouts_total Data-plane connections closed after the configured idle timeout.\n",
            "# TYPE spike_connections_idle_timeouts_total counter\n",
            "spike_connections_idle_timeouts_total {}\n",
            "# HELP spike_connection_kill_requests_total Accepted connection cancellation requests.\n",
            "# TYPE spike_connection_kill_requests_total counter\n",
            "spike_connection_kill_requests_total {}\n",
            "# HELP spike_traffic_upload_bytes_total Bytes received from data-plane clients.\n",
            "# TYPE spike_traffic_upload_bytes_total counter\n",
            "spike_traffic_upload_bytes_total {}\n",
            "# HELP spike_traffic_download_bytes_total Bytes sent to data-plane clients.\n",
            "# TYPE spike_traffic_download_bytes_total counter\n",
            "spike_traffic_download_bytes_total {}\n",
            "# HELP spike_connections_active_upload_bytes Bytes received on live data-plane connections.\n",
            "# TYPE spike_connections_active_upload_bytes gauge\n",
            "spike_connections_active_upload_bytes {}\n",
            "# HELP spike_connections_active_download_bytes Bytes sent on live data-plane connections.\n",
            "# TYPE spike_connections_active_download_bytes gauge\n",
            "spike_connections_active_download_bytes {}\n",
            "# HELP spike_traffic_upload_bytes_per_second Process upload rate over the last sampling window.\n",
            "# TYPE spike_traffic_upload_bytes_per_second gauge\n",
            "spike_traffic_upload_bytes_per_second {}\n",
            "# HELP spike_traffic_download_bytes_per_second Process download rate over the last sampling window.\n",
            "# TYPE spike_traffic_download_bytes_per_second gauge\n",
            "spike_traffic_download_bytes_per_second {}\n",
            "# HELP spike_dns_cache_entries Current real-address DNS cache entries.\n",
            "# TYPE spike_dns_cache_entries gauge\n",
            "spike_dns_cache_entries {}\n",
            "# HELP spike_dns_cache_stale_entries Expired real-address DNS cache entries retained for optimistic refresh.\n",
            "# TYPE spike_dns_cache_stale_entries gauge\n",
            "spike_dns_cache_stale_entries {}\n",
            "# HELP spike_dns_refreshing_entries DNS names currently being refreshed.\n",
            "# TYPE spike_dns_refreshing_entries gauge\n",
            "spike_dns_refreshing_entries {}\n",
            "# HELP spike_dns_refresh_successes_total Successful optimistic DNS cache refreshes.\n",
            "# TYPE spike_dns_refresh_successes_total counter\n",
            "spike_dns_refresh_successes_total {}\n",
            "# HELP spike_dns_refresh_failures_total Failed optimistic DNS cache refreshes that retained stale answers.\n",
            "# TYPE spike_dns_refresh_failures_total counter\n",
            "spike_dns_refresh_failures_total {}\n",
            "# HELP spike_dns_fake_ip_entries Current fake-IP mappings.\n",
            "# TYPE spike_dns_fake_ip_entries gauge\n",
            "spike_dns_fake_ip_entries {}\n",
            "# HELP spike_dns_real_ip_mappings Current client-scoped real-IP domain mappings.\n",
            "# TYPE spike_dns_real_ip_mappings gauge\n",
            "spike_dns_real_ip_mappings {}\n",
            "# HELP spike_control_events_sequence Latest runtime event sequence.\n",
            "# TYPE spike_control_events_sequence gauge\n",
            "spike_control_events_sequence {}\n",
            "# HELP spike_control_events_retained Runtime events retained in memory.\n",
            "# TYPE spike_control_events_retained gauge\n",
            "spike_control_events_retained {}\n",
            "# HELP spike_group_test_tasks Group test tasks retained by status.\n",
            "# TYPE spike_group_test_tasks gauge\n",
            "spike_group_test_tasks{{status=\"queued\"}} {}\n",
            "spike_group_test_tasks{{status=\"running\"}} {}\n",
            "spike_group_test_tasks{{status=\"completed\"}} {}\n",
            "spike_group_test_tasks{{status=\"cancelled\"}} {}\n",
            "spike_group_test_tasks{{status=\"failed\"}} {}\n",
            "# HELP spike_provider_refresh_enabled Whether remote provider refresh is configured.\n",
            "# TYPE spike_provider_refresh_enabled gauge\n",
            "spike_provider_refresh_enabled {}\n",
            "# HELP spike_provider_refreshing Whether a provider refresh is running.\n",
            "# TYPE spike_provider_refreshing gauge\n",
            "spike_provider_refreshing {}\n",
            "# HELP spike_provider_sources Configured remote provider sources.\n",
            "# TYPE spike_provider_sources gauge\n",
            "spike_provider_sources{{kind=\"policy\"}} {}\n",
            "spike_provider_sources{{kind=\"ruleset\"}} {}\n",
            "# HELP spike_provider_refresh_attempts_total Provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_attempts_total counter\n",
            "spike_provider_refresh_attempts_total {}\n",
            "# HELP spike_provider_refresh_successes_total Successful provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_successes_total counter\n",
            "spike_provider_refresh_successes_total {}\n",
            "# HELP spike_provider_refresh_failures_total Failed provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_failures_total counter\n",
            "spike_provider_refresh_failures_total {}\n",
            "# HELP spike_provider_refresh_consecutive_failures Current provider refresh failure streak.\n",
            "# TYPE spike_provider_refresh_consecutive_failures gauge\n",
            "spike_provider_refresh_consecutive_failures {}\n",
        ),
        env!("CARGO_PKG_VERSION"),
        metrics.uptime_seconds,
        metrics.started_at_unix,
        metrics.revision,
        metrics.connections.live,
        metrics.connections.started_total,
        metrics.connections.finished_total,
        metrics.connections.succeeded_total,
        metrics.connections.failed_total,
        metrics.connections.idle_timeouts_total,
        metrics.connections.kill_requests_total,
        metrics.traffic.upload_bytes_total,
        metrics.traffic.download_bytes_total,
        metrics.traffic.active_upload_bytes,
        metrics.traffic.active_download_bytes,
        metrics.traffic.upload_bytes_per_second,
        metrics.traffic.download_bytes_per_second,
        metrics.dns.cache_entries,
        metrics.dns.stale_cache_entries,
        metrics.dns.refreshing_entries,
        metrics.dns.refresh_successes_total,
        metrics.dns.refresh_failures_total,
        metrics.dns.fake_ip_entries,
        metrics.dns.real_ip_mappings,
        metrics.events.sequence,
        metrics.events.retained,
        metrics.group_tests.queued,
        metrics.group_tests.running,
        metrics.group_tests.completed,
        metrics.group_tests.cancelled,
        metrics.group_tests.failed,
        u8::from(metrics.provider_refresh.enabled),
        u8::from(metrics.provider_refresh.refreshing),
        metrics.provider_refresh.policy_providers,
        metrics.provider_refresh.ruleset_providers,
        metrics.provider_refresh.attempts_total,
        metrics.provider_refresh.successes_total,
        metrics.provider_refresh.failures_total,
        metrics.provider_refresh.consecutive_failures,
    );
    use std::fmt::Write as _;
    let retransmissions = &metrics.smart_tcp_retransmissions;
    let _ = writeln!(
        output,
        concat!(
            "# HELP spike_smart_tcp_retransmission_samples_total Linux TCP_INFO samples used by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmission_samples_total counter\n",
            "spike_smart_tcp_retransmission_samples_total {}\n",
            "# HELP spike_smart_tcp_retransmitted_segments_total Retransmitted TCP segments observed by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmitted_segments_total counter\n",
            "spike_smart_tcp_retransmitted_segments_total {}\n",
            "# HELP spike_smart_tcp_segments_out_total Outbound TCP segments covered by smart retransmission samples.\n",
            "# TYPE spike_smart_tcp_segments_out_total counter\n",
            "spike_smart_tcp_segments_out_total {}\n",
            "# HELP spike_smart_tcp_retransmission_unavailable_total Smart connections without a TCP_INFO sample.\n",
            "# TYPE spike_smart_tcp_retransmission_unavailable_total counter\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_platform\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_transport\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"sampling_error\"}} {}",
        ),
        retransmissions.samples_total,
        retransmissions.retransmitted_segments_total,
        retransmissions.segments_out_total,
        retransmissions.unsupported_platform_total,
        retransmissions.unsupported_transport_total,
        retransmissions.sampling_errors_total,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_outbound_connect_duration_seconds",
        "Completed top-level outbound dial latency; successes and failures are included.",
        &metrics.latency.outbound_connect,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_first_remote_byte_duration_seconds",
        "Latency from connection tracking start to the first remote payload byte.",
        &metrics.latency.first_remote_byte,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_group_probe_duration_seconds",
        "Completed group probe latency; successes, failures, and timeouts are included.",
        &metrics.latency.group_probe,
    );
    append_session_pool_metrics(&mut output, &metrics.session_pools);
    output
}

fn append_session_pool_metrics(
    output: &mut String,
    pools: &[crate::runtime::ControlSessionPoolMetrics],
) {
    use std::fmt::Write as _;

    output.push_str(
        "# HELP spike_session_pool_keys Current session pool routing keys.\n\
         # TYPE spike_session_pool_keys gauge\n\
         # HELP spike_session_pool_sessions Current physical sessions retained by a pool.\n\
         # TYPE spike_session_pool_sessions gauge\n\
         # HELP spike_session_pool_active Current sessions with active logical work.\n\
         # TYPE spike_session_pool_active gauge\n\
         # HELP spike_session_pool_capacity_keys Maximum routing keys retained by a pool.\n\
         # TYPE spike_session_pool_capacity_keys gauge\n\
         # HELP spike_session_pool_capacity_sessions_per_key Maximum physical sessions retained per key.\n\
         # TYPE spike_session_pool_capacity_sessions_per_key gauge\n\
         # HELP spike_session_pool_events_total Session pool lifecycle events.\n\
         # TYPE spike_session_pool_events_total counter\n",
    );
    for pool in pools {
        let name = &pool.name;
        let _ = writeln!(
            output,
            "spike_session_pool_keys{{pool=\"{name}\"}} {}",
            pool.keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_sessions{{pool=\"{name}\"}} {}",
            pool.sessions
        );
        if let Some(active) = pool.active {
            let _ = writeln!(
                output,
                "spike_session_pool_active{{pool=\"{name}\"}} {active}"
            );
        }
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_keys{{pool=\"{name}\"}} {}",
            pool.max_keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_sessions_per_key{{pool=\"{name}\"}} {}",
            pool.max_sessions_per_key
        );
        for (event, value) in [
            ("reuse", pool.reuses_total),
            ("miss", pool.misses_total),
            ("created", pool.created_total),
            ("rebuild", pool.rebuilds_total),
            ("eviction", pool.evictions_total),
            ("failure", pool.failures_total),
        ] {
            let _ = writeln!(
                output,
                "spike_session_pool_events_total{{pool=\"{name}\",event=\"{event}\"}} {value}"
            );
        }
        if let Some(reason) = &pool.last_failure {
            let _ = writeln!(
                output,
                "spike_session_pool_last_failure{{pool=\"{name}\",reason=\"{reason}\"}} 1"
            );
        }
    }
}

fn append_prometheus_histogram(
    output: &mut String,
    name: &str,
    help: &str,
    histogram: &crate::runtime::ControlLatencyHistogram,
) {
    use std::fmt::Write as _;

    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} histogram");
    for bucket in &histogram.buckets {
        let seconds = bucket.upper_bound_ms as f64 / 1_000.0;
        let _ = writeln!(output, "{name}_bucket{{le=\"{seconds}\"}} {}", bucket.count);
    }
    let _ = writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {}", histogram.count);
    let _ = writeln!(output, "{name}_count {}", histogram.count);
    let _ = writeln!(
        output,
        "{name}_sum {}",
        histogram.sum_microseconds as f64 / 1_000_000.0
    );
}

async fn control_connections(State(state): State<ControlApiState>) -> Response {
    let (sequence, live, recent) = state.plane.conn_log.snapshot().await;
    control_json(
        StatusCode::OK,
        crate::runtime::ControlConnections {
            schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
            ok: true,
            sequence,
            live,
            recent,
        },
    )
}

async fn control_events(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state.plane.events.snapshot_filtered(
            query.after,
            query.limit,
            query.kind.as_deref(),
            query.category.as_deref(),
            query.severity.as_deref(),
        ),
    )
}

async fn control_logs(State(state): State<ControlApiState>, RawQuery(query): RawQuery) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state.plane.events.logs(query.after, query.limit),
    )
}

async fn control_event_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.after = query.after.max(last_event_id(&headers));
    control_stream(
        Arc::clone(&state.plane.events),
        query.after,
        query.kind,
        ControlStreamMode::Events,
    )
}

async fn control_log_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.after = query.after.max(last_event_id(&headers));
    control_stream(
        Arc::clone(&state.plane.events),
        query.after,
        Some("log".to_string()),
        ControlStreamMode::Logs,
    )
}

#[derive(Debug)]
struct ControlEventQuery {
    after: u64,
    limit: usize,
    kind: Option<String>,
    category: Option<String>,
    severity: Option<String>,
}

impl ControlEventQuery {
    fn parse(query: Option<&str>) -> Self {
        let query = query.unwrap_or_default();
        let after = query_param(query, "after")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let limit = query_param(query, "limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_CONTROL_EVENT_LIMIT)
            .clamp(1, MAX_CONTROL_EVENT_LIMIT);
        let kind = query_param(query, "kind")
            .filter(|kind| !kind.is_empty())
            .map(ToOwned::to_owned);
        let category = query_param(query, "category")
            .filter(|category| !category.is_empty())
            .map(ToOwned::to_owned);
        let severity = query_param(query, "severity")
            .filter(|severity| !severity.is_empty())
            .map(ToOwned::to_owned);
        Self {
            after,
            limit,
            kind,
            category,
            severity,
        }
    }
}

fn last_event_id(headers: &HeaderMap) -> u64 {
    headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
enum ControlStreamMode {
    Events,
    Logs,
}

struct ControlStreamState {
    receiver: tokio::sync::broadcast::Receiver<crate::runtime::ControlEvent>,
    floor: u64,
    kind: Option<String>,
    mode: ControlStreamMode,
}

fn control_stream(
    events: Arc<RuntimeEventLog>,
    after: u64,
    kind: Option<String>,
    mode: ControlStreamMode,
) -> Response {
    let receiver = events.subscribe();
    let snapshot = events.snapshot(after, MAX_CONTROL_EVENT_LIMIT, kind.as_deref());
    let floor = after.max(snapshot.sequence);
    let backlog = snapshot
        .events
        .into_iter()
        .filter_map(move |event| sse_event(event, mode))
        .map(Ok::<_, Infallible>);
    let live = stream::unfold(
        ControlStreamState {
            receiver,
            floor,
            kind,
            mode,
        },
        |mut state| async move {
            loop {
                match state.receiver.recv().await {
                    Ok(event) => {
                        if event.sequence <= state.floor {
                            continue;
                        }
                        state.floor = event.sequence;
                        if state.kind.as_deref().is_some_and(|kind| event.kind != kind) {
                            continue;
                        }
                        if let Some(event) = sse_event(event, state.mode) {
                            return Some((Ok::<_, Infallible>(event), state));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        let gap = SseEvent::default().event("gap").data(
                            serde_json::json!({
                                "missed": missed,
                                "resume_after": state.floor,
                            })
                            .to_string(),
                        );
                        return Some((Ok::<_, Infallible>(gap), state));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(stream::iter(backlog).chain(live))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

fn sse_event(event: crate::runtime::ControlEvent, mode: ControlStreamMode) -> Option<SseEvent> {
    let id = event.sequence.to_string();
    match mode {
        ControlStreamMode::Events => Some(
            SseEvent::default()
                .event(event.kind.clone())
                .id(id)
                .data(serde_json::to_string(&event).ok()?),
        ),
        ControlStreamMode::Logs => {
            let entry = crate::runtime::ControlLogEntry::from_event(event)?;
            Some(
                SseEvent::default()
                    .event("log")
                    .id(id)
                    .data(serde_json::to_string(&entry).ok()?),
            )
        }
    }
}

async fn control_connection_kill(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid connection id");
    };
    let status = state.plane.conn_log.kill(id).await;
    match status {
        crate::runtime::stats::KillConnectionStatus::Requested
        | crate::runtime::stats::KillConnectionStatus::AlreadyRequested => {
            let already_requested = matches!(
                status,
                crate::runtime::stats::KillConnectionStatus::AlreadyRequested
            );
            control_json(
                StatusCode::OK,
                crate::runtime::ControlConnectionKill {
                    schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
                    ok: true,
                    id,
                    already_requested,
                },
            )
        }
        crate::runtime::stats::KillConnectionStatus::NotFound => control_error(
            StatusCode::NOT_FOUND,
            format!("connection {id} is not live"),
        ),
    }
}

async fn control_groups(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_groups().await)
}

async fn control_dns_query(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(name) = value.get("name").and_then(|value| value.as_str()) else {
        return control_error(StatusCode::BAD_REQUEST, "name must be a string");
    };
    let qtype_name = match value.get("qtype") {
        Some(value) => match value.as_str() {
            Some(value) => value,
            None => return control_error(StatusCode::BAD_REQUEST, "qtype must be a string"),
        },
        None => "A",
    };
    let qtype = if qtype_name.eq_ignore_ascii_case("A") {
        1
    } else if qtype_name.eq_ignore_ascii_case("AAAA") {
        28
    } else {
        return control_error(StatusCode::BAD_REQUEST, "qtype must be A or AAAA");
    };
    let client_mode = match value.get("client") {
        Some(value) => match value.as_bool() {
            Some(value) => value,
            None => return control_error(StatusCode::BAD_REQUEST, "client must be a boolean"),
        },
        None => false,
    };
    match state.plane.query_dns(name, qtype, client_mode).await {
        Ok(query) => control_json(StatusCode::OK, query),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_profiles(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_profile_list())
}

async fn control_profiles_current(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    match state.plane.surge_current_profile(&query) {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_profiles_check(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid profile check JSON"),
    };
    let value = state.plane.surge_profile_check(&request);
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_profiles_switch(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid profile switch JSON"),
    };
    match state.plane.surge_profile_switch(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_dns_cache(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_dns_cache().await)
}

async fn control_dns_delay(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_dns_delay().await;
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_modules(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_modules();
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_modules_update(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid module update JSON"),
    };
    match state.plane.surge_modules_update(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_dns_flush(State(state): State<ControlApiState>) -> Response {
    match state.plane.flush_dns().await {
        Ok(flushed) => control_json(StatusCode::OK, flushed),
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_reload(State(state): State<ControlApiState>) -> Response {
    match state.plane.reload().await {
        Ok(reload) => control_json(StatusCode::OK, reload),
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_reload_preview(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.preview_reload().await)
}

async fn control_providers(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_providers())
}

async fn control_provider_refresh(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let id = match parse_provider_refresh_id(&body) {
        Ok(id) => id,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state
        .plane
        .force_refresh_providers_request(id.as_deref())
        .await
    {
        Ok(refreshed) => control_json(StatusCode::OK, refreshed),
        Err(error @ ProviderRefreshRequestError::Disabled)
        | Err(error @ ProviderRefreshRequestError::Busy) => {
            control_error(StatusCode::CONFLICT, error.to_string())
        }
        Err(error @ ProviderRefreshRequestError::NotFound) => {
            control_error(StatusCode::NOT_FOUND, error.to_string())
        }
        Err(ProviderRefreshRequestError::Failed(error)) => {
            control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
        }
    }
}

async fn control_provider_refresh_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let provider_id = match parse_provider_refresh_id(&body) {
        Ok(id) => id,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state.plane.start_provider_refresh_task(provider_id) {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error @ ProviderRefreshRequestError::Disabled)
        | Err(error @ ProviderRefreshRequestError::Busy) => {
            control_error(StatusCode::CONFLICT, error.to_string())
        }
        Err(error @ ProviderRefreshRequestError::NotFound) => {
            control_error(StatusCode::NOT_FOUND, error.to_string())
        }
        Err(ProviderRefreshRequestError::Failed(error)) => {
            control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
        }
    }
}

async fn control_provider_refresh_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    match state.plane.provider_refresh_task(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(StatusCode::NOT_FOUND, "provider refresh task not found"),
    }
}

fn parse_provider_refresh_id(body: &[u8]) -> std::result::Result<Option<String>, String> {
    if body.is_empty() {
        return Ok(None);
    }
    let value = parse_json_value(body)?;
    Ok(value
        .get("id")
        .and_then(|value| value.as_str())
        .map(str::to_owned))
}

async fn control_group_select(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    let retest_active = match serde_json::from_slice::<Value>(&body) {
        Ok(value) => match parse_retest_active(&value) {
            Ok(retest_active) => retest_active,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        },
        Err(_) => true,
    };
    let member = parse_member_body(&body).or_else(|| {
        query
            .as_deref()
            .and_then(|query| query_param(query, "member"))
            .map(ToOwned::to_owned)
    });
    let Some(member) = member else {
        return control_error(StatusCode::BAD_REQUEST, "missing member");
    };
    match state
        .plane
        .select_group_with_options(&name, &member, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_clear_selection(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let retest_active = if body.is_empty() {
        true
    } else {
        let value = match parse_json_value(&body) {
            Ok(value) => value,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        };
        match parse_retest_active(&value) {
            Ok(retest_active) => retest_active,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        }
    };
    match state
        .plane
        .clear_group_selection_with_options(&name, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value.get("member").and_then(|value| value.as_str());
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "missing group");
    }
    match state.plane.test_group(group, member).await {
        Ok(test) => control_json(StatusCode::OK, test),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test_start(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value.get("member").and_then(|value| value.as_str());
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "missing group");
    }
    match state.plane.start_group_test(group, member).await {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test_tasks(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let limit = query
        .as_deref()
        .and_then(|query| query_param(query, "limit"))
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_GROUP_TEST_TASK_LIMIT)
        .clamp(1, MAX_GROUP_TEST_TASK_LIMIT);
    control_json(StatusCode::OK, state.plane.group_test_tasks(limit))
}

async fn control_group_test_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid group test task id");
    };
    match state.plane.group_test_task(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("group test task {id} was not found"),
        ),
    }
}

async fn control_group_test_cancel(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid group test task id");
    };
    match state.plane.cancel_group_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("group test task {id} was not found"),
        ),
    }
}

async fn control_throughput_test_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request =
        match serde_json::from_slice::<crate::runtime::ControlThroughputTestRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return control_error(StatusCode::BAD_REQUEST, "invalid throughput test JSON");
            }
        };
    match state.plane.start_throughput_test(request) {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_throughput_test_tasks(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let limit = query
        .as_deref()
        .and_then(|query| query_param(query, "limit"))
        .and_then(|value| value.parse().ok())
        .unwrap_or(20);
    control_json(StatusCode::OK, state.plane.throughput_tests(limit))
}

async fn control_throughput_test_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid throughput test id");
    };
    match state.plane.throughput_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("throughput test {id} was not found"),
        ),
    }
}

async fn control_throughput_test_cancel(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid throughput test id");
    };
    match state.plane.cancel_throughput_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("throughput test {id} was not found"),
        ),
    }
}

fn spike_outbound_mode(mode: crate::runtime::router::OutboundMode) -> &'static str {
    match mode {
        crate::runtime::router::OutboundMode::Direct => "direct",
        crate::runtime::router::OutboundMode::Global => "proxy",
        crate::runtime::router::OutboundMode::Rule => "rule",
    }
}

fn parse_spike_outbound_mode(value: &str) -> Option<crate::runtime::router::OutboundMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "direct" => Some(crate::runtime::router::OutboundMode::Direct),
        "proxy" | "global" => Some(crate::runtime::router::OutboundMode::Global),
        "rule" => Some(crate::runtime::router::OutboundMode::Rule),
        _ => None,
    }
}

fn spike_feature_enabled(state: &ControlApiState, name: &str) -> Option<bool> {
    let snap = state.plane.current();
    match name {
        "mitm" => Some(snap.http_inspect.mitm.is_some()),
        "rewrite" => Some(
            !snap.http_inspect.rewrite.url.is_empty()
                || !snap.http_inspect.rewrite.headers.is_empty()
                || !snap.http_inspect.body.is_empty()
                || !snap.http_inspect.map_local.is_empty(),
        ),
        "scripting" => Some(!snap.scripts.definitions().is_empty()),
        "capture" => state
            .plane
            .readiness()
            .checks
            .iter()
            .find(|check| check.name == "capture")
            .and_then(|check| check.expected)
            .map(|expected| expected > 0),
        "system_proxy" | "enhanced_mode" => Some(false),
        _ => None,
    }
}

async fn spike_feature(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match spike_feature_enabled(&state, &name) {
        Some(enabled) => control_json(StatusCode::OK, serde_json::json!({ "enabled": enabled })),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("feature `{name}` is not mapped"),
        ),
    }
}

async fn spike_feature_set(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(requested) = request.get("enabled").and_then(|value| value.as_bool()) else {
        return control_error(StatusCode::BAD_REQUEST, "enabled must be a boolean");
    };
    let Some(enabled) = spike_feature_enabled(&state, &name) else {
        return control_error(
            StatusCode::NOT_FOUND,
            format!("feature `{name}` is not mapped"),
        );
    };
    if requested != enabled {
        return control_error(
            StatusCode::BAD_REQUEST,
            format!("feature `{name}` cannot be toggled through the /spike API"),
        );
    }
    control_json(StatusCode::OK, serde_json::json!({ "enabled": enabled }))
}

async fn spike_outbound(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }),
    )
}

async fn spike_outbound_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(mode) = request
        .get("mode")
        .and_then(|value| value.as_str())
        .and_then(parse_spike_outbound_mode)
    else {
        return control_error(
            StatusCode::BAD_REQUEST,
            "mode must be direct, proxy, or rule",
        );
    };
    let policy = request
        .get("policy")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    match state
        .plane
        .set_outbound(crate::runtime::ControlOutboundRequest { mode, policy })
        .await
    {
        Ok(outbound) => control_json(
            StatusCode::OK,
            serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn spike_outbound_global(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policy": outbound.global_policy }),
    )
}

async fn spike_outbound_global_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(policy) = request
        .get("policy")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
    else {
        return control_error(StatusCode::BAD_REQUEST, "policy is required");
    };
    match state
        .plane
        .set_outbound(crate::runtime::ControlOutboundRequest {
            mode: crate::runtime::router::OutboundMode::Global,
            policy: Some(policy),
        })
        .await
    {
        Ok(outbound) => control_json(
            StatusCode::OK,
            serde_json::json!({ "policy": outbound.global_policy }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn spike_policies(State(state): State<ControlApiState>) -> Response {
    let policies = state.plane.list_policies().await;
    let names = policies
        .policies
        .iter()
        .map(|policy| policy.name.clone())
        .collect::<Vec<_>>();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policies": names, "details": policies.policies }),
    )
}

async fn spike_policy_groups(State(state): State<ControlApiState>) -> Response {
    let groups = state.plane.list_groups().await;
    let policy_groups = groups
        .groups
        .into_iter()
        .map(|group| {
            serde_json::json!({
                "name": group.name,
                "type": group.kind,
                "policies": group.members,
                "policy": group.selected,
                "hidden": group.hidden,
            })
        })
        .collect::<Vec<_>>();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policy_groups": policy_groups }),
    )
}

async fn spike_policy_group_select(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let Some(group_name) = query_param(&query, "group_name") else {
        return control_error(StatusCode::BAD_REQUEST, "group_name is required");
    };
    let Some(selected) = state.plane.selected_group_member(group_name).await else {
        return control_error(
            StatusCode::NOT_FOUND,
            format!("group `{group_name}` was not found"),
        );
    };
    control_json(StatusCode::OK, serde_json::json!({ "policy": selected }))
}

async fn spike_policy_group_select_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = request
        .get("group_name")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let policy = request
        .get("policy")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    if group.is_empty() || policy.is_empty() {
        return control_error(
            StatusCode::BAD_REQUEST,
            "group_name and policy are required",
        );
    }
    match state.plane.select_group(group, policy).await {
        Ok(selection) => control_json(
            StatusCode::OK,
            serde_json::json!({ "policy": selection.member }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn surge_policy_detail(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let Some(policy_name) = query.get("policy_name") else {
        return control_error(StatusCode::BAD_REQUEST, "policy_name is required");
    };
    let value = state.plane.surge_policy_detail(policy_name).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_policy_group_test_results(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        state.plane.surge_policy_group_test_results().await,
    )
}

async fn surge_policy_group_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = request
        .get("group_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "group_name is required");
    }
    let value = state.plane.surge_policy_group_test(group).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_requests_recent(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(false).await)
}

async fn surge_requests_active(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(true).await)
}

async fn surge_requests_kill(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(id) = request.get("id").and_then(Value::as_u64) else {
        return control_error(StatusCode::BAD_REQUEST, "id is required");
    };
    let value = state.plane.surge_request_kill(id).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_events(State(state): State<ControlApiState>, RawQuery(query): RawQuery) -> Response {
    let query = parse_http_api_query(query.as_deref());
    control_json(StatusCode::OK, state.plane.surge_events(&query))
}

async fn surge_rules(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_rules())
}

async fn surge_traffic(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_traffic().await)
}

async fn surge_log_level(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(level) = request.get("level").and_then(Value::as_str) else {
        return control_error(StatusCode::BAD_REQUEST, "level is required");
    };
    let value = state.plane.surge_log_level(level);
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_unsupported() -> Response {
    control_json(
        StatusCode::NOT_IMPLEMENTED,
        surge_unsupported_value("this official Surge HTTP API endpoint is not mapped by Spike"),
    )
}

async fn control_select(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value
        .get("member")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let retest_active = match parse_retest_active(&value) {
        Ok(retest_active) => retest_active,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    if group.is_empty() || member.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "need group and member");
    }
    match state
        .plane
        .select_group_with_options(group, member, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_clear_select(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let retest_active = match parse_retest_active(&value) {
        Ok(retest_active) => retest_active,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "need group");
    }
    match state
        .plane
        .clear_group_selection_with_options(group, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_rule_match(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let host = query_param(&query, "host").unwrap_or("example.com");
    let port = query_param(&query, "port")
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(443);
    let snap = state.plane.current();
    let mut meta = crate::runtime::router::RequestMeta {
        host: host.to_string(),
        port,
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    let detail = snap
        .router
        .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
        .await;
    control_json(StatusCode::OK, detail)
}

async fn control_route_explain(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlRouteExplainRequest>(&body)
    {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid route context JSON"),
    };
    let host = request
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return control_error(StatusCode::BAD_REQUEST, "host must contain 1 to 253 bytes");
    }
    if request.port == 0 {
        return control_error(StatusCode::BAD_REQUEST, "port must be greater than zero");
    }
    let protocol = request.protocol.trim().to_ascii_uppercase();
    if protocol.is_empty()
        || protocol.len() > 16
        || !protocol
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return control_error(
            StatusCode::BAD_REQUEST,
            "protocol must be a 1 to 16 character alphanumeric tag",
        );
    }
    if request.in_port == Some(0) {
        return control_error(StatusCode::BAD_REQUEST, "in_port must be greater than zero");
    }
    if request.source_port == Some(0) {
        return control_error(
            StatusCode::BAD_REQUEST,
            "source_port must be greater than zero",
        );
    }

    let snap = state.plane.current();
    let mut meta = crate::runtime::router::RequestMeta {
        host: host.clone(),
        port: request.port,
        ip: request.destination_ip,
        src_ip: request.source_ip,
        src_port: request.source_port,
        in_port: request.in_port,
        protocol: Some(protocol.clone()),
        user_agent: request.user_agent.clone(),
        url: request.url.clone(),
        process_name: request.process_name.clone(),
        process_path: request.process_path.clone(),
        process_cgroup: request.process_cgroup.clone(),
        ..Default::default()
    };
    let detail = snap
        .router
        .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
        .await;
    let resolution = snap
        .engine
        .explain_policy(&detail.policy, &host, &protocol)
        .await;
    let matched_rule = crate::runtime::ControlMatchedRule {
        id: detail.rule_index.map_or_else(
            || "DEFAULT".into(),
            |index| format!("{}#{index}", detail.rule_type),
        ),
        kind: detail.rule_type,
        index: detail.rule_index,
        value: detail.rule_value,
        resolved_ip: detail.resolved_ip.and_then(|ip| ip.parse().ok()),
    };
    let explanation = crate::runtime::ControlRouteExplanation {
        schema_version: crate::runtime::CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION,
        ok: resolution.error.is_none(),
        revision: snap.revision,
        context: crate::runtime::ControlRouteContext {
            host,
            port: request.port,
            protocol,
            source_ip: request.source_ip,
            source_port: request.source_port,
            in_port: request.in_port,
            destination_ip: request.destination_ip,
            user_agent: request.user_agent,
            url: request.url,
            process_name: request.process_name,
            process_path: request.process_path,
            process_cgroup: request.process_cgroup,
        },
        matched_rule,
        rule_policy: detail.policy,
        resolution,
    };
    control_json(StatusCode::OK, explanation)
}

async fn control_not_found() -> Response {
    control_error(StatusCode::NOT_FOUND, "not found")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn group_runtime_persistence_honors_minimum_interval() {
        let unchanged = (1, 7);
        let previous = Some(unchanged);
        let changed = (1, 8);
        assert!(group_runtime_persist_due(None, changed, None));
        assert!(!group_runtime_persist_due(previous, unchanged, None));
        assert!(!group_runtime_persist_due(
            previous,
            changed,
            Some(GROUP_RUNTIME_PERSIST_INTERVAL - Duration::from_millis(1)),
        ));
        assert!(group_runtime_persist_due(
            previous,
            changed,
            Some(GROUP_RUNTIME_PERSIST_INTERVAL),
        ));
    }

    #[test]
    fn reload_activation_error_retains_rollback_failures() {
        let error = reload_activation_failure(
            anyhow::anyhow!("listener activation failed"),
            vec![
                anyhow::anyhow!("TPROXY restore failed"),
                anyhow::anyhow!("route restore failed"),
            ],
        );
        let message = format!("{error:#}");
        assert!(message.contains("listener activation failed"));
        assert!(message.contains("TPROXY restore failed"));
        assert!(message.contains("route restore failed"));
    }

    fn provider_status(
        enabled: bool,
        consecutive_failures: u32,
    ) -> crate::runtime::ControlProviderRefresh {
        crate::runtime::ControlProviderRefresh {
            enabled,
            policy_providers: usize::from(enabled),
            ruleset_providers: 0,
            interval_seconds: enabled.then_some(3600),
            next_attempt_unix: None,
            refreshing: false,
            backoff_seconds: None,
            last_attempt_unix: None,
            last_success_unix: None,
            last_result: (consecutive_failures > 0).then(|| "error".into()),
            attempts_total: u64::from(consecutive_failures),
            successes_total: 0,
            failures_total: u64::from(consecutive_failures),
            consecutive_failures,
        }
    }

    fn table_with_external_group() -> PolicyTable {
        let profile = parse_str(
            "[Proxy Group]\nRemote = select, policy-path=https://example.test/list\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile).unwrap()
    }

    fn external_provider(
        id: &str,
        type_name: &str,
        source: &str,
        group: Option<&str>,
        updated: u64,
    ) -> ExternalProvider {
        ExternalProvider {
            id: id.into(),
            type_name: type_name.into(),
            source: source.into(),
            source_kind: "remote".into(),
            group: group.map(str::to_string),
            status: "ready".into(),
            last_updated_unix: Some(updated),
            update_interval_seconds: 3600,
        }
    }

    fn control_provider(
        provider: &ExternalProvider,
        updated: u64,
    ) -> crate::runtime::ControlProvider {
        crate::runtime::ControlProvider {
            id: provider.id.clone(),
            type_name: provider.type_name.clone(),
            source: provider.source.clone(),
            source_kind: provider.source_kind.clone(),
            group: provider.group.clone(),
            status: "ready".into(),
            last_updated_unix: Some(updated),
            update_interval_seconds: provider.update_interval_seconds,
        }
    }

    #[test]
    fn unauthenticated_control_host_accepts_only_loopback_authorities() {
        for host in [
            "localhost",
            "LOCALHOST:6170",
            "localhost.:6170",
            "127.0.0.1:6170",
            "[::1]:6170",
        ] {
            assert!(is_local_control_host(host), "host={host}");
        }
        for host in [
            "example.test:6170",
            "127.0.0.2.example.test:6170",
            "192.0.2.1:6170",
            "[2001:db8::1]:6170",
            "",
        ] {
            assert!(!is_local_control_host(host), "host={host}");
        }
    }

    #[test]
    fn query_credentials_are_limited_to_event_streams() {
        let request = |uri| {
            axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        assert!(control_request_authorized(
            &request("/spike/events/stream?x-key=mock-secret"),
            "mock-secret"
        ));
        assert!(control_request_authorized(
            &request("/spike/logs/stream?X-Key=mock-secret"),
            "mock-secret"
        ));
        for uri in [
            "/spike/status?x-key=mock-secret",
            "/spike/reload?x-key=mock-secret",
            "/v1/policies?x-key=mock-secret",
        ] {
            assert!(!control_request_authorized(&request(uri), "mock-secret"));
        }
    }

    #[test]
    fn rules_api_redacts_remote_fields_without_hiding_rule_structure() {
        let redacted = ControlPlane::redact_control_rule(
            "RULE-SET,\"https://mock-user:mock-pass@rules.example.test/private,list?token=mock-secret#fragment\",Proxy",
        );

        assert!(redacted.starts_with("RULE-SET,"));
        assert!(redacted.ends_with(",Proxy"));
        assert!(redacted.contains("rules.example.test/REDACTED?REDACTED"));
        for secret in [
            "mock-user",
            "mock-pass",
            "private,list",
            "mock-secret",
            "fragment",
        ] {
            assert!(!redacted.contains(secret));
        }
    }

    #[test]
    fn provider_refresh_results_do_not_spread_aggregate_failure() {
        use crate::runtime::ControlProviderRefreshItemStatus::{Failed, Skipped, Succeeded};

        let updated = external_provider(
            "policy-group-updated",
            "policy-group",
            "https://updated.example.test/list",
            Some("Updated"),
            10,
        );
        let failed = external_provider(
            "policy-group-failed",
            "policy-group",
            "https://failed.example.test/list",
            Some("Failed"),
            10,
        );
        let skipped = external_provider(
            "ruleset-skipped",
            "ruleset",
            "https://rules.example.test/list",
            None,
            10,
        );
        let before = vec![updated.clone(), failed.clone(), skipped.clone()];
        let after = vec![
            control_provider(&updated, 11),
            control_provider(&failed, 10),
            control_provider(&skipped, 10),
        ];
        let failed_source =
            crate::runtime::provider::remote_cache::redact_remote_url(&failed.source);
        let error =
            format!("policy-path loading failed: Failed: {failed_source}: connection error");

        let results = provider_refresh_results(&before, &after, None, false, Some(&error));
        assert_eq!(results[0].status, Succeeded);
        assert_eq!(results[0].error, None);
        assert_eq!(results[1].status, Failed);
        assert_eq!(results[1].error.as_deref(), Some(error.as_str()));
        assert_eq!(results[2].status, Skipped);
        assert_eq!(results[2].error, None);
    }

    #[test]
    fn successful_single_refresh_marks_only_the_selected_source() {
        use crate::runtime::ControlProviderRefreshItemStatus::{Skipped, Succeeded};

        let selected = external_provider(
            "policy-group-selected",
            "policy-group",
            "https://selected.example.test/list",
            Some("Selected"),
            10,
        );
        let unrelated = external_provider(
            "ruleset-unrelated",
            "ruleset",
            "https://rules.example.test/list",
            None,
            10,
        );
        let before = vec![selected.clone(), unrelated.clone()];
        let after = vec![
            control_provider(&selected, 11),
            control_provider(&unrelated, 10),
        ];

        let results =
            provider_refresh_results(&before, &after, Some("policy-group-selected"), true, None);
        assert_eq!(results[0].status, Succeeded);
        assert_eq!(results[1].status, Skipped);
    }

    #[test]
    fn incomplete_policy_paths_are_detected_for_strict_provider_refreshes() {
        let table = table_with_external_group();
        let empty_report = PolicyPathReport::default();
        assert!(ensure_policy_paths_complete(&table, &empty_report).is_ok());

        let failed_report = PolicyPathReport {
            errors: vec!["Remote: fetch failed".to_string()],
            ..Default::default()
        };
        let error = ensure_policy_paths_complete(&table, &failed_report).unwrap_err();
        assert!(error.to_string().contains("loading failed"));

        let mut complete = table_with_external_group();
        complete
            .groups
            .get_mut("Remote")
            .unwrap()
            .members
            .push("DIRECT".to_string());
        assert!(ensure_policy_paths_complete(&complete, &PolicyPathReport::default()).is_ok());
    }

    #[test]
    fn readiness_transitions_without_failing_on_provider_refresh() {
        use crate::runtime::ControlReadinessStatus::{Degraded, NotReady, Ready};

        let runtime = RuntimeReadiness::new(1, 1);
        let starting = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(!starting.ok);
        assert_eq!(starting.status, NotReady);
        assert_eq!(starting.revision, Some(1));

        let listener = runtime.listener_guard();
        let capture = runtime.capture_guard();
        runtime.mark_serving();
        let ready = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(ready.ok);
        assert_eq!(ready.status, Ready);

        let degraded = readiness_report(1, runtime.snapshot(), &provider_status(true, 2));
        assert!(degraded.ok);
        assert_eq!(degraded.status, Degraded);
        assert_eq!(
            degraded
                .checks
                .iter()
                .find(|check| check.name == "providers")
                .map(|check| check.reason.as_str()),
            Some("provider_refresh_failed")
        );

        drop(listener);
        let listener_lost = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(!listener_lost.ok);
        assert_eq!(listener_lost.status, NotReady);
        assert_eq!(
            listener_lost
                .checks
                .iter()
                .find(|check| check.name == "listeners")
                .map(|check| (check.active, check.expected)),
            Some((Some(0), Some(1)))
        );

        runtime.begin_shutdown();
        let stopping = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert_eq!(stopping.status, NotReady);
        assert_eq!(
            stopping
                .checks
                .iter()
                .find(|check| check.name == "runtime")
                .map(|check| check.reason.as_str()),
            Some("runtime_shutting_down")
        );
        drop(capture);
    }
}
