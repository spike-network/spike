use super::*;
use crate::runtime::geoip;

#[cfg(feature = "bench-internals")]
pub mod bench;
mod gateway;
mod http_dispatch;
mod modules;
mod network;
mod policy_details;
mod reload;
pub(super) mod resource_refresh;
mod resources;
mod views;

#[cfg(test)]
mod tests;

/// Proof that the reload and device locks of one control plane are held,
/// acquired in that order. Required to activate an editor snapshot.
#[doc(hidden)]
pub struct EditorActivationGuard<'a> {
    plane_addr: usize,
    _reload: tokio::sync::MutexGuard<'a, ()>,
    _device: tokio::sync::MutexGuard<'a, ()>,
}

test_support_fields! {
    /// Outcome of a background refresh of the resources that were due.
    pub struct DueProviderRefresh {
        /// Present when at least one resource was refreshed and activated.
        pub(super) reload: Option<crate::runtime::ControlReload>,
        /// Resources that kept their previous cache because the fetch failed.
        pub(super) failures: Vec<String>,
    }
}

use reload::{FetchedProvider, ReloadCacheTarget, SnapshotActivationReason};
use views::{connections_changes, connections_view, processes_view};

impl ControlPlane {
    test_support_fn! {
        pub(crate) fn provider_refresh_status(&self) -> crate::runtime::ControlProviderRefresh {
            let mut status = self.provider_refresh_state.snapshot();
            status.refreshing |= self
                .external_provider_inventory(&self.current())
                .iter()
                .any(|provider| self.provider_items.get(&provider.id).refreshing);
            status
        }
    }
    test_support_fn! {
        pub(crate) fn new(parts: ControlPlaneParts) -> Self {
            let ControlPlaneParts {
                state,
                conn_log,
                directories,
                stores,
                events,
                transparent,
                readiness,
                listeners,
                log_filter,
                profile_log_reload,
                stop_token,
                embedded_host,
            } = parts;
            let current = state.load();
            let provider_refresh = current.provider_refresh;
            let profile_path = current.profile_path.clone();
            let current_revision = current.revision;
            let bundled_geodata = current.geoip.bundled().clone();
            drop(current);
            let group_tests = GroupTestTaskManager::new(
                Arc::clone(&events),
                100,
                crate::runtime::group::GROUP_TEST_MAX_ACTIVE_TASKS,
                current_revision,
            );
            let throughput_tests = ThroughputTaskManager::new(Arc::clone(&events));
            let (script_event_sender, script_event_receiver) = tokio::sync::mpsc::channel(64);
            let started_at = Instant::now();
            let started_at_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let plane = Self {
                state,
                conn_log,
                profile_path: profile_path.clone(),
                active_profile: StdMutex::new(profile_path),
                directories,
                bundled_geodata,
                stores: ArcSwap::from_pointee(stores),
                events,
                group_tests,
                extensions: Default::default(),
                throughput_tests,
                started_at,
                started_at_unix,
                provider_refresh_state: ProviderRefreshState::new(provider_refresh),
                provider_items: Default::default(),
                provider_refresh_notify: tokio::sync::Notify::new(),
                resource_resume_notify: tokio::sync::Notify::new(),
                provider_refresh_engine: Default::default(),
                provider_refresh_tasks: StdMutex::new(BTreeMap::new()),
                provider_refresh_task_ids: AtomicU64::new(0),
                module_updates: module_tasks::ModuleUpdates::default(),
                security_bans: StdMutex::new(security_ban::SecurityBanTracker::default()),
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
                host_network_provided: AtomicBool::new(false),
                editor_network: Default::default(),
                last_network_change: StdMutex::new(None),
                script_control_plane: StdMutex::new(None),
                script_event_sender,
                script_event_receiver: StdMutex::new(Some(script_event_receiver)),
                managed_notify: tokio::sync::Notify::new(),
                stop_requested: AtomicBool::new(false),
                stop_token,
                embedded_host,
                host_features: StdMutex::new(None),
                host_feature_requests: StdMutex::new(BTreeMap::new()),
                host_feature_request_ids: AtomicU64::new(0),
                metered: Arc::default(),
            };
            plane.record_snapshot_provider_loads(&plane.current());
            plane
        }
    }

    test_support_fn! {
        pub(super) fn temporary_rules(&self) -> Vec<crate::runtime::router::TemporaryRuleEntry> {
            self.state.load().router.temporary_rules()
        }
    }

    test_support_fn! {
        pub(super) async fn change_temporary_rules(
            &self,
            change: TemporaryRuleChange,
        ) -> Result<Vec<crate::runtime::router::TemporaryRuleEntry>> {
            let _guard = self.reload_lock.lock().await;
            let snapshot = self.state.load_full();
            let mut entries = snapshot.router.temporary_rules();
            let mut last_id = snapshot.router.last_temporary_rule_id();
            match change {
                TemporaryRuleChange::Add(rule) => {
                    ensure!(last_id < u64::MAX, "temporary rule ID space exhausted");
                    last_id += 1;
                    entries.push(crate::runtime::router::TemporaryRuleEntry { id: last_id, rule });
                }
                TemporaryRuleChange::Replace(id, rule) => {
                    let entry = entries
                        .iter_mut()
                        .find(|entry| entry.id == id)
                        .context("temporary rule not found")?;
                    entry.rule = rule;
                }
                TemporaryRuleChange::Remove(id) => {
                    let before = entries.len();
                    entries.retain(|entry| entry.id != id);
                    ensure!(entries.len() != before, "temporary rule not found");
                }
                TemporaryRuleChange::Clear => entries.clear(),
            }
            for entry in &entries {
                ensure!(
                    !entry.rule.is_empty()
                        && entry.rule.len() <= 4096
                        && !entry.rule.contains(['\n', '\r']),
                    "temporary rule must be a single line of at most 4096 bytes"
                );
            }
            snapshot
                .router
                .replace_temporary_rules(entries.clone(), last_id, &snapshot.profile)?;
            Ok(entries)
        }
    }

    test_support_fn! {
        pub(crate) fn attach_current_runtime(self: &Arc<Self>) {
            let weak = Arc::downgrade(self);
            *self
                .script_control_plane
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(weak.clone());
            let snap = self.current();
            bind_script_runtime(
                &snap,
                &self.events,
                Some(weak as Weak<dyn crate::runtime::control_hooks::ControlHooks>),
            );
            snap.router
                .attach_metered_mode(Some(Arc::clone(&self.metered)));
            activate_mtproto_runtime(&snap);
            self.follow_network_metered_request(&snap);
        }
    }

    pub fn set_host_feature_states(
        &self,
        system_proxy: bool,
        enhanced_mode: bool,
        helper_ready: bool,
    ) {
        *self.host_features.lock().unwrap_or_else(|e| e.into_inner()) = Some(HostFeatureStates {
            system_proxy,
            enhanced_mode,
            helper_ready,
        });
    }

    pub fn complete_host_feature_request(
        &self,
        id: u64,
        result: Result<bool, String>,
    ) -> Result<()> {
        let sender = self
            .host_feature_requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&id)
            .with_context(|| format!("unknown host feature request {id}"))?;
        sender
            .send(result)
            .map_err(|_| anyhow!("host feature request {id} expired"))
    }

    async fn request_host_feature(&self, name: &str, enabled: bool) -> Result<bool> {
        let host = *self
            .host_features
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ensure!(
            self.embedded_host && host.is_some_and(|state| state.helper_ready),
            "macOS helper is unavailable for feature `{name}`"
        );
        let id = self
            .host_feature_request_ids
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.host_feature_requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(id, sender);
        let _pending = PendingHostFeatureRequest {
            id,
            requests: &self.host_feature_requests,
        };
        self.events.publish(
            "host-feature.request",
            spike_control_types::ControlHostFeatureRequest {
                id,
                name: name.to_owned(),
                enabled,
            },
        );
        let result = tokio::time::timeout(Duration::from_secs(15), receiver).await;
        let applied = result
            .context("macOS host did not respond to feature request")?
            .context("macOS host stopped handling feature request")?
            .map_err(anyhow::Error::msg)?;
        ensure!(
            applied == enabled,
            "macOS host reported `{name}` as {applied}, requested {enabled}"
        );
        Ok(applied)
    }

    pub(crate) fn request_stop(&self) -> Value {
        let first_request = !self.stop_requested.swap(true, Ordering::AcqRel);
        if self.embedded_host || first_request {
            let token = self.stop_token.clone();
            let events = Arc::clone(&self.events);
            let embedded_host = self.embedded_host;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if embedded_host {
                    events.publish("runtime.stop-requested", serde_json::json!({}));
                } else {
                    token.cancel();
                }
            });
        }
        serde_json::json!({"ok": true, "stopping": true})
    }

    #[doc(hidden)]
    pub fn current_stores(&self) -> Arc<RuntimeStores> {
        self.stores.load_full()
    }

    /// Directories owned by this plane, for the editor layer.
    #[doc(hidden)]
    pub fn editor_directories(&self) -> &crate::runtime::RuntimeDirectories {
        &self.directories
    }

    /// The loaded snapshot, for the editor layer.
    #[doc(hidden)]
    pub fn editor_loaded_snapshot(&self) -> Arc<crate::runtime::snapshot::RuntimeSnapshot> {
        self.state.load_full()
    }

    /// Serialises editor reads against reloads; hold it while comparing
    /// the loaded snapshot with the active profile.
    #[doc(hidden)]
    pub async fn editor_reload_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }

    /// Cancelled when the plane stops; editor workers observe it.
    #[doc(hidden)]
    pub fn editor_stop_token(&self) -> &tokio_util::sync::CancellationToken {
        &self.stop_token
    }

    /// True once the plane is stopping or has been asked to stop.
    #[doc(hidden)]
    pub fn editor_runtime_stopping(&self) -> bool {
        self.stop_token.is_cancelled()
            || self
                .stop_requested
                .load(std::sync::atomic::Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn editor_bundled_geodata(&self) -> &crate::runtime::BundledGeodata {
        &self.bundled_geodata
    }

    #[doc(hidden)]
    pub fn editor_runtime_metrics(&self) -> Arc<crate::runtime::stats::RuntimeMetrics> {
        self.conn_log.runtime_metrics()
    }

    /// Startup-derived reload settings that editor validation must mirror.
    #[doc(hidden)]
    pub fn editor_reload_config(&self) -> &super::ReloadRuntimeConfig {
        &self.transparent.reload_config
    }

    #[doc(hidden)]
    pub fn editor_gateway_config(
        &self,
    ) -> Option<Arc<crate::runtime::capture::gateway::GatewayRuntimeConfig>> {
        self.transparent.gateway_config()
    }

    /// Activate an editor-prepared snapshot while `guard` holds this plane's
    /// reload and device locks.
    #[doc(hidden)]
    pub async fn editor_activate_prepared_snapshot(
        &self,
        guard: &EditorActivationGuard<'_>,
        current: Arc<RuntimeSnapshot>,
        snapshot: Arc<RuntimeSnapshot>,
        stores: Arc<RuntimeStores>,
    ) -> Result<crate::runtime::ControlReload> {
        ensure!(
            guard.plane_addr == std::ptr::from_ref(self).addr(),
            "editor activation guard belongs to another control plane"
        );
        self.activate_prepared_snapshot_locked(current, snapshot, stores, true, false)
            .await
    }

    /// Blocking acquisition of the reload lock and then the device lock,
    /// for editor worker threads that activate a prepared snapshot.
    #[doc(hidden)]
    pub fn editor_activation_guard_blocking(&self) -> EditorActivationGuard<'_> {
        let reload = self.reload_lock.blocking_lock();
        let device = self.device_lock.blocking_lock();
        EditorActivationGuard {
            plane_addr: std::ptr::from_ref(self).addr(),
            _reload: reload,
            _device: device,
        }
    }

    /// Announce an activation made through `editor_activate_prepared_snapshot`.
    #[doc(hidden)]
    pub fn editor_publish_activation(&self, reload: &crate::runtime::ControlReload) {
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", reload);
        self.managed_notify.notify_one();
    }

    /// Blocking form of `editor_reload_guard`, for editor worker threads.
    #[doc(hidden)]
    pub fn editor_reload_guard_blocking(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.blocking_lock()
    }

    /// Typed slots for state owned by layers built on the control plane.
    #[doc(hidden)]
    pub fn extensions(&self) -> &super::extensions::ControlExtensions {
        &self.extensions
    }

    /// Capture a process-local network binding for an editor test. Source and
    /// runtime snapshot bindings must be verified independently.
    #[doc(hidden)]
    pub fn read_editor_network_revision(&self) -> Result<crate::runtime::EditorNetworkRevision> {
        anyhow::ensure!(
            super::editor_network::EDITOR_NETWORK_SUPPORTED,
            "Editor network revisions are unsupported on this platform"
        );
        self.editor_network.capture()
    }

    #[doc(hidden)]
    pub fn verify_editor_network_revision(
        &self,
        expected: &crate::runtime::EditorNetworkRevision,
    ) -> Result<()> {
        self.editor_network.verify(expected)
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
        let providers = self.providers_for_snapshot(&snap);
        readiness_report(snap.revision, runtime, &providers)
    }

    pub fn status(&self) -> crate::runtime::ControlStatus {
        let snap = self.current();
        crate::runtime::ControlStatus {
            schema_version: crate::runtime::CONTROL_STATUS_SCHEMA_VERSION,
            ok: true,
            revision: Some(snap.revision),
            profile: snap.profile_path.display().to_string(),
            loaded_at_unix: snap.loaded_at_unix,
            uptime_seconds: Some(self.started_at.elapsed().as_secs()),
            core_version: Some(crate::VERSION.into()),
            core_commit: option_env!("SPIKE_CORE_COMMIT").map(str::to_owned),
            app_version: option_env!("SPIKE_MAC_VERSION").map(str::to_owned),
            platform_os: Some(std::env::consts::OS.into()),
            platform_os_version: super::platform::details().os_version.clone(),
            platform_arch: Some(std::env::consts::ARCH.into()),
            device_model: super::platform::details().device_model.clone(),
            groups: snap.engine.policy_counts().0,
            leaves: snap.engine.policy_counts().1,
            rules: snap.router.rule_count(),
            geoip_loaded: snap.geoip.loaded(),
            geodata: Some(crate::runtime::ControlGeodataStatus {
                automatic_updates: !snap.general.disable_geoip_db_auto_update,
                country: geoip::database_status(
                    snap.geoip.database_info(),
                    snap.general.geoip_maxmind_url.as_deref(),
                    &geoip::db_path(&self.directories.cache_dir),
                ),
                asn: geoip::database_status(
                    snap.geoip.asn_database_info(),
                    snap.general.asn_maxmind_url.as_deref(),
                    &geoip::asn_db_path(&self.directories.cache_dir),
                ),
            }),
            dns_servers: snap.dns.configured_server_strings(),
            listeners: self.listeners(),
            gateway: self.gateway_status(&snap),
            provider_refresh: Some(self.provider_refresh_status()),
            network_change: Some(self.network_change_status()),
            network_setting: snap
                .network_setting
                .as_ref()
                .map(|setting| setting.status()),
            capture_restart_required: snap.capture_restart_required(),
            metered_mode: Some(self.metered.status()),
            outbound: Some(self.outbound()),
            features: self.feature_states(),
        }
    }

    /// Desktop system-proxy settings from one active runtime snapshot.
    pub fn system_proxy_settings(&self) -> (Vec<String>, bool, bool) {
        let snapshot = self.current();
        let domains = snapshot
            .general
            .skip_proxy
            .iter()
            .map(crate::runtime::general::SkipPattern::to_config_string)
            .collect();
        (
            domains,
            snapshot.general.set_system_socks_proxy,
            snapshot.general.exclude_simple_hostnames,
        )
    }

    /// Active explicit proxy, MTProto, and TCP forwarding listeners for `/status`.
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
        if let Some(mtproto) = snap.mtproto.as_ref()
            && let Ok(address) = mtproto.listen_addr()
        {
            listeners.push(crate::runtime::ControlListener {
                kind: "mtproto".into(),
                address: address.to_string(),
            });
        }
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

    /// Adds one temporary rule and returns its identifier.
    pub async fn add_temporary_rule(&self, rule: String) -> Result<u64> {
        let entries = self
            .change_temporary_rules(TemporaryRuleChange::Add(rule))
            .await?;
        entries
            .last()
            .map(|entry| entry.id)
            .context("temporary rule was not added")
    }

    pub fn traffic_overview(&self) -> crate::runtime::ControlTrafficOverview {
        self.conn_log.runtime_metrics().traffic_overview()
    }

    pub fn traffic_stat_records(
        &self,
        period: crate::runtime::ControlTrafficStatPeriod,
    ) -> crate::runtime::ControlTrafficStatRecords {
        self.conn_log.runtime_metrics().traffic_stat_records(period)
    }

    pub async fn performance(&self) -> crate::runtime::ControlPerformance {
        let snap = self.state.load_full();
        let connections = self.conn_log.metrics().await;
        let dns = snap.dns.metrics().await;
        crate::runtime::ControlPerformance {
            schema_version: crate::runtime::CONTROL_PERFORMANCE_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            uptime_seconds: self.started_at.elapsed().as_secs(),
            resident_bytes: performance::resident_bytes(),
            physical_footprint_bytes: performance::physical_footprint_bytes(),
            active_connections: connections.live,
            dns_cache_entries: dns.cache_entries,
            virtual_ip_entries: dns.fake_ip_entries,
            temporary_rule_entries: snap.router.temporary_rule_count(),
        }
    }

    pub fn rule_usage(&self, offset: usize, limit: usize) -> crate::runtime::ControlRuleUsage {
        let snap = self.state.load();
        let (total, temporary_generation, rules) = snap.router.rule_usage_page(offset, limit);
        crate::runtime::ControlRuleUsage {
            schema_version: crate::runtime::CONTROL_RULE_USAGE_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            temporary_generation,
            offset,
            total,
            rules,
        }
    }

    /// Zero rule hit counters and return the refreshed declarations.
    pub fn reset_rule_hits(&self) -> crate::runtime::ControlRuleDeclarations {
        self.state.load().router.reset_rule_hits();
        self.rule_declarations()
    }

    pub async fn connections(&self) -> crate::runtime::ControlConnections {
        self.connections_after(None).await
    }

    /// With a current `recent_after` cursor, `recent` carries only connections
    /// finished since that cursor and `recent_ids` lists the full recent order.
    pub async fn connections_after(
        &self,
        recent_after: Option<&str>,
    ) -> crate::runtime::ControlConnections {
        let snapshot = self.conn_log.snapshot_shared().await;
        let filter = self.conn_log.http_capture().memory_filter().await;
        connections_view(snapshot, &filter, recent_after)
    }

    /// Connection lists changed after `since`, a cursor from an earlier
    /// response; without a usable cursor the complete lists with `reset`.
    pub async fn connections_changes(
        &self,
        since: Option<&str>,
    ) -> crate::runtime::ControlConnectionsChanges {
        let filter = self.conn_log.http_capture().memory_filter().await;
        connections_changes(&self.conn_log, &filter, since).await
    }

    /// Counters for views that only need to know whether to fetch more.
    pub async fn connections_summary(&self) -> crate::runtime::ControlConnectionsSummary {
        let (revision, recent) = self.conn_log.revision_and_recent().await;
        let connections = self.conn_log.metrics().await;
        let traffic = self.conn_log.runtime_metrics().traffic_snapshot();
        crate::runtime::ControlConnectionsSummary {
            schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
            ok: true,
            revision,
            live: connections.live,
            recent,
            started_total: connections.started_total,
            finished_total: connections.finished_total,
            succeeded_total: connections.succeeded_total,
            failed_total: connections.failed_total,
            kill_requests_total: connections.kill_requests_total,
            active_upload_bytes: connections.active_upload_bytes,
            active_download_bytes: connections.active_download_bytes,
            upload_bytes_per_second: traffic.upload_bytes_per_second,
            download_bytes_per_second: traffic.download_bytes_per_second,
        }
    }

    /// One cheap read that says which views are stale: runtime revision, event
    /// sequence, connection counters and the capture revision.
    pub async fn refresh_summary(&self) -> crate::runtime::ControlRefreshSummary {
        let connections = self.connections_summary().await;
        let http_capture = self.conn_log.http_capture().summary().await;
        let (event_sequence, _) = self.events.metrics();
        crate::runtime::ControlRefreshSummary {
            schema_version: crate::runtime::CONTROL_REFRESH_SCHEMA_VERSION,
            ok: true,
            runtime_revision: self.state.load().revision,
            event_namespace: self.events.namespace().to_owned(),
            event_sequence,
            connections,
            http_capture,
        }
    }

    /// Announced revisions behind `GET /spike/refresh/stream`; in-process
    /// hosts read the same announcements without HTTP.
    pub fn refresh_changes(
        &self,
    ) -> tokio::sync::watch::Receiver<crate::runtime::RefreshRevisions> {
        self.conn_log.refresh_changes()
    }

    /// Live and recent connections visible under the memory filter, grouped by process.
    pub async fn processes(&self) -> crate::runtime::ControlProcesses {
        let snapshot = self.conn_log.snapshot_shared().await;
        let filter = self.conn_log.http_capture().memory_filter().await;
        processes_view(&snapshot, &filter)
    }

    pub async fn http_capture_status(&self) -> crate::runtime::ControlHttpCaptureStatus {
        self.conn_log.http_capture().status().await
    }

    pub async fn http_capture_records(&self) -> crate::runtime::ControlHttpCaptureRecords {
        self.conn_log.http_capture().records().await
    }

    pub async fn http_capture_changes(
        &self,
        since: Option<&str>,
    ) -> crate::runtime::ControlHttpCaptureChanges {
        self.conn_log.http_capture().changes(since).await
    }

    pub async fn http_capture_records_after(
        &self,
        after: u64,
        limit: usize,
    ) -> crate::runtime::ControlHttpCaptureRecords {
        self.conn_log
            .http_capture()
            .records_after(after, limit)
            .await
    }

    pub async fn http_capture_record(
        &self,
        id: u64,
    ) -> Option<crate::runtime::ControlHttpCaptureRecord> {
        self.conn_log.http_capture().record(id).await
    }

    pub async fn configure_http_capture(
        &self,
        settings: crate::runtime::ControlHttpCaptureSettings,
    ) -> Result<crate::runtime::ControlHttpCaptureStatus> {
        self.conn_log.http_capture().configure(settings).await
    }

    pub async fn edit_http_capture(
        &self,
        edit: crate::runtime::ControlHttpCaptureEdit,
    ) -> Result<crate::runtime::ControlHttpCaptureStatus> {
        self.conn_log.http_capture().edit(edit).await
    }

    pub async fn clear_http_capture(&self) -> crate::runtime::ControlHttpCaptureStatus {
        self.conn_log.http_capture().clear().await
    }

    pub fn recent_events(&self, after: u64, limit: usize) -> crate::runtime::ControlEvents {
        self.events.snapshot(after, limit, None)
    }

    /// Publishes the `core.panicked` event. The panic message stays in the
    /// crash report file; the event only names where to find it.
    pub fn publish_core_panicked(&self, report: &crate::runtime::panic_guard::PanicReport) {
        self.events.publish(
            crate::runtime::panic_guard::PANIC_EVENT_KIND,
            serde_json::json!({
                "code": crate::runtime::user_error::codes::CORE_PANICKED.code,
                "report_path": report.report_path.as_ref().map(|path| path.display().to_string()),
                "location": report.location,
                "thread": report.thread,
                "core_version": report.core_version,
                "occurred_at_unix_ms": report.occurred_at_unix_ms,
                "restart": "process",
            }),
        );
    }

    pub fn recent_logs(&self, after: u64, limit: usize) -> crate::runtime::ControlLogs {
        self.events.logs(after, limit)
    }

    pub fn subscribe_events(
        &self,
    ) -> tokio::sync::broadcast::Receiver<Arc<crate::runtime::RuntimeEvent>> {
        self.events.subscribe()
    }

    pub async fn terminate_connection(
        &self,
        id: u64,
    ) -> Result<crate::runtime::ControlConnectionKill> {
        let status = self.conn_log.kill(id).await;
        match status {
            crate::runtime::stats::KillConnectionStatus::Requested
            | crate::runtime::stats::KillConnectionStatus::AlreadyRequested => {
                Ok(crate::runtime::ControlConnectionKill {
                    schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
                    ok: true,
                    id,
                    already_requested: matches!(
                        status,
                        crate::runtime::stats::KillConnectionStatus::AlreadyRequested
                    ),
                })
            }
            crate::runtime::stats::KillConnectionStatus::NotFound => {
                anyhow::bail!("connection {id} is not live")
            }
        }
    }

    pub fn current(&self) -> arc_swap::Guard<Arc<RuntimeSnapshot>> {
        self.state.load()
    }

    /// Apply the current network's `cellular-mode` request on network edges.
    fn follow_network_metered_request(&self, snap: &RuntimeSnapshot) {
        let requested = snap
            .network_setting
            .as_ref()
            .is_some_and(|setting| setting.requests_metered_mode());
        let Some(transition) = self.metered.observe_network(requested) else {
            return;
        };
        let enabled = transition == crate::runtime::metered::MeteredTransition::Enabled;
        info!(
            enabled,
            "metered network mode changed automatically for the current network"
        );
        self.events.publish(
            "feature.changed",
            serde_json::json!({ "name": "cellular_mode", "enabled": enabled, "automatic": true }),
        );
    }

    pub fn set_metered_mode_allowed_process_paths(&self, paths: Vec<String>) -> Result<()> {
        self.metered.set_allowed_process_paths(paths)
    }

    /// Profile path the plane currently treats as active.
    #[doc(hidden)]
    pub fn active_profile_path(&self) -> PathBuf {
        self.active_profile
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn panels(&self) -> Value {
        let snapshot = self.current();
        serde_json::json!({
            "ok": true,
            "revision": snapshot.revision,
            "panels": snapshot.panels.views(),
        })
    }

    pub async fn refresh_panel(
        &self,
        name: &str,
        trigger: crate::runtime::PanelTrigger,
    ) -> Result<Value> {
        let snapshot = self.current();
        let panel = snapshot
            .panels
            .refresh(name, trigger, &snapshot.scripts)
            .await?;
        Ok(serde_json::json!({
            "ok": panel.error.is_none(),
            "revision": snapshot.revision,
            "panel": panel,
        }))
    }

    pub async fn evaluate_script_editor(
        &self,
        request: crate::runtime::ScriptEditorEvaluationRequest,
    ) -> Result<crate::runtime::ScriptEditorEvaluationResult> {
        self.current().scripts.evaluate_editor(request).await
    }

    /// Local FFI editor only: source text must not be exposed through Control API.
    pub async fn read_remote_script_source(
        &self,
        request: crate::runtime::ScriptSourceReadRequest,
    ) -> Result<crate::runtime::ScriptSourceDocument> {
        let snap = self.current();
        let policy = crate::runtime::snapshot::active_remote_fetch_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        crate::runtime::script::read_remote_script_source(
            request,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_dir: self.directories.cache_dir.clone(),
                cache_writes: false,
                prefer_stale_cache: true,
                ..Default::default()
            },
            &policy,
        )
        .await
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

    pub fn mitm_state(&self) -> crate::runtime::ControlMitmState {
        use base64::Engine as _;

        let snap = self.current();
        let settings = crate::profile::MitmProfileSettings::from_profile(&snap.profile);
        let list = |value: Option<&str>| {
            value
                .into_iter()
                .flat_map(|value| value.split(','))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        };
        crate::runtime::ControlMitmState {
            schema_version: 1,
            ok: true,
            revision: snap.revision,
            profile: snap.profile_path.display().to_string(),
            configured: settings.is_some(),
            configured_enabled: settings.as_ref().is_some_and(|value| value.enabled),
            available: snap.http_inspect.mitm_available(),
            enabled: snap.http_inspect.mitm_enabled(),
            hostnames: list(
                settings
                    .as_ref()
                    .and_then(|value| value.hostname.as_deref()),
            ),
            disabled_hostnames: list(
                settings
                    .as_ref()
                    .and_then(|value| value.hostname_disabled.as_deref()),
            ),
            client_source_addresses: list(
                settings
                    .as_ref()
                    .and_then(|value| value.client_source_address.as_deref()),
            ),
            skip_server_cert_verify: settings
                .as_ref()
                .is_some_and(|value| value.skip_server_cert_verify),
            auto_quic_block: settings.as_ref().is_none_or(|value| value.auto_quic_block),
            h2: settings.as_ref().is_some_and(|value| value.h2),
            ca_certificate_base64: snap.http_inspect.mitm.as_ref().map(|runtime| {
                base64::engine::general_purpose::STANDARD.encode(runtime.public_ca_certificate())
            }),
        }
    }

    pub fn feature_states(&self) -> Vec<crate::runtime::ControlFeature> {
        let snap = self.current();
        let host_features = *self.host_features.lock().unwrap_or_else(|e| e.into_inner());
        let rewrite_available = !snap.http_inspect.rewrite.url.is_empty()
            || !snap.http_inspect.rewrite.headers.is_empty()
            || !snap.http_inspect.body.is_empty()
            || snap.http_inspect.has_map_local();
        vec![
            feature_state(
                "mitm",
                "MitM",
                snap.http_inspect.mitm_enabled(),
                snap.http_inspect.mitm_available(),
                snap.http_inspect.mitm_available(),
            ),
            feature_state(
                "rewrite",
                "Rewrite",
                rewrite_available && snap.scripts.rewrite_enabled(),
                true,
                rewrite_available,
            ),
            feature_state(
                "scripting",
                "Scripting",
                snap.scripts.enabled() && snap.scripts.has_configured_scripts(),
                true,
                snap.scripts.has_configured_scripts(),
            ),
            feature_state(
                "http_capture",
                "HTTP Capture",
                snap.scripts.capture_enabled(),
                true,
                true,
            ),
            // TUN ingress is not a user-controlled packet recording session.
            feature_state("packet_capture", "Packet Capture", false, false, false),
            feature_state(
                "system_proxy",
                "System Proxy",
                host_features.is_some_and(|state| state.system_proxy),
                self.embedded_host && host_features.is_some_and(|state| state.helper_ready),
                host_features.is_some_and(|state| state.helper_ready),
            ),
            feature_state(
                "enhanced_mode",
                "Enhanced Mode",
                host_features.is_some_and(|state| state.enhanced_mode),
                false,
                host_features.is_some_and(|state| state.helper_ready),
            ),
            feature_state(
                "cellular_mode",
                "Metered Network Mode",
                self.metered.enabled(),
                true,
                true,
            ),
        ]
    }

    pub async fn set_feature_enabled(&self, name: &str, enabled: bool) -> Result<bool> {
        let snap = self.current();
        let applied = match name {
            "mitm" => {
                if !snap.http_inspect.set_mitm_enabled(enabled) {
                    bail!("MitM is not configured in the active profile");
                }
                enabled
            }
            "rewrite" => {
                snap.scripts
                    .set_feature(crate::runtime::script::ScriptFeature::Rewrite, enabled);
                enabled && self.feature_available("rewrite")
            }
            "scripting" => {
                if enabled && !snap.scripts.has_configured_scripts() {
                    bail!("no scripts are configured in the active profile");
                }
                snap.scripts
                    .set_feature(crate::runtime::script::ScriptFeature::Execution, enabled);
                enabled
            }
            "http_capture" | "capture" => {
                let mut settings = self.conn_log.http_capture().status().await.settings;
                settings.enabled = enabled;
                self.conn_log
                    .http_capture()
                    .configure(settings)
                    .await
                    .context("update HTTP capture")?;
                snap.scripts
                    .set_feature(crate::runtime::script::ScriptFeature::Capture, enabled);
                enabled
            }
            "system_proxy" => self.request_host_feature(name, enabled).await?,
            "cellular_mode" => {
                self.metered.set_enabled(enabled);
                enabled
            }
            "enhanced_mode" | "packet_capture" => {
                bail!("feature `{name}` is controlled by the macOS application, not the engine")
            }
            _ => bail!("unsupported feature `{name}`"),
        };
        self.events.publish(
            "feature.changed",
            serde_json::json!({ "name": name, "enabled": applied }),
        );
        Ok(applied)
    }

    pub(super) fn external_provider_inventory(
        &self,
        snap: &RuntimeSnapshot,
    ) -> Vec<ExternalProvider> {
        let base_dir = snap.profile_path.parent().unwrap_or_else(|| Path::new("."));
        let mut providers = list_external_providers(
            &snap.ruleset_resources,
            &snap.engine.refresh_specs(),
            &self.directories.cache_dir,
            base_dir,
            &snap.remote_include_resources,
            &snap.scripts.script_resources(),
            &snap.ruleset_source_references,
        );
        providers.extend(crate::runtime::provider::refresh::list_map_local_providers(
            &snap.http_inspect.map_local_resources(),
            &self.directories.cache_dir,
        ));
        providers.extend(crate::runtime::provider::refresh::list_geodata_providers(
            &snap.general,
            &snap.geoip.provider_status(),
            &self.directories.cache_dir,
        ));
        providers
    }

    pub fn list_providers(&self) -> crate::runtime::ControlProviders {
        let snap = self.current();
        self.providers_for_snapshot(&snap)
    }

    fn providers_for_snapshot(&self, snap: &RuntimeSnapshot) -> crate::runtime::ControlProviders {
        let providers: Vec<_> = self
            .external_provider_inventory(snap)
            .into_iter()
            .map(|provider| {
                let state = self.provider_items.get(&provider.id);
                control_provider_from_external(provider, state)
            })
            .collect();
        crate::runtime::ControlProviders {
            schema_version: crate::runtime::CONTROL_PROVIDERS_SCHEMA_VERSION,
            ok: true,
            refreshing: providers.iter().any(|provider| provider.refreshing),
            providers,
        }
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

    pub async fn avoided_policies(&self) -> spike_control_types::ControlPolicyAvoidance {
        let snap = self.state.load_full();
        spike_control_types::ControlPolicyAvoidance {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            policies: snap.engine.avoided_policies().await,
        }
    }

    pub async fn update_policy_avoidance(
        &self,
        request: &spike_control_types::ControlPolicyAvoidanceRequest,
    ) -> Result<spike_control_types::ControlPolicyAvoidance> {
        use spike_control_types::ControlPolicyAvoidanceAction as Wire;
        let action = match request.action {
            Wire::Add => crate::runtime::PolicyAvoidanceAction::Add,
            Wire::Remove => crate::runtime::PolicyAvoidanceAction::Remove,
            Wire::Clear => crate::runtime::PolicyAvoidanceAction::Clear,
        };
        if action != crate::runtime::PolicyAvoidanceAction::Clear && request.policies.is_empty() {
            anyhow::bail!("policies must name at least one policy");
        }
        let _selection_guard = self.selection_lock.lock().await;
        let snap = self.state.load_full();
        let policies = snap
            .engine
            .update_policy_avoidance(action, &request.policies)
            .await?;
        let avoidance = spike_control_types::ControlPolicyAvoidance {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            policies,
        };
        self.events.publish("policy.avoidance_changed", &avoidance);
        Ok(avoidance)
    }

    pub async fn list_groups(&self) -> crate::runtime::ControlGroups {
        let snap = self.state.load_full();
        let out = crate::runtime::http_api::context::list_context_groups(&snap.engine).await;
        crate::runtime::ControlGroups {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            groups: out,
        }
    }

    pub(super) async fn selected_group_member(&self, group: &str) -> Option<String> {
        let snap = self.state.load_full();
        let group = snap.engine.find_group(group)?;
        snap.engine.current_selection(&group.name).await
    }

    pub async fn list_policies(&self) -> crate::runtime::ControlPolicies {
        let snap = self.state.load_full();
        let policies = crate::runtime::http_api::context::list_context_policies(&snap.engine).await;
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
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        let group = definition.name.clone();
        let results = snap
            .engine
            .test_group(&group, member, Some(Arc::clone(&snap.dns)))
            .await?;
        let results = crate::runtime::http_api::context::group_probe_results(results);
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
                paths: result.paths,
                underlying: result.underlying,
                ok: result.ok,
                latency_ms: result.latency_ms,
                error_code: result
                    .error
                    .as_deref()
                    .and_then(crate::runtime::user_error::status_message_code),
                error: result.error,
                tested_at_unix_ms: Some(crate::runtime::group_test_tasks::unix_time_ms()),
                udp_ok: None,
                udp_latency_ms: None,
                udp_error: None,
                udp_error_code: None,
            })
            .collect())
    }

    pub async fn query_dns(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
        interface: Option<&str>,
    ) -> Result<crate::runtime::ControlDnsQuery> {
        let snap = self.state.load_full();
        let diagnostic = match interface {
            Some(interface) => {
                if client_mode {
                    anyhow::bail!("interface cannot be combined with client fake-IP mode");
                }
                snap.dns
                    .query_diagnostic_on_interface(name, qtype, interface)
                    .await?
            }
            None => snap.dns.query_diagnostic(name, qtype, client_mode).await?,
        };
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
            qtype: match qtype {
                1 => "A",
                28 => "AAAA",
                _ => "ALL",
            }
            .into(),
            mode: if client_mode { "client" } else { "real" }.into(),
            source: diagnostic.source,
            cached: diagnostic.cached,
            elapsed_ms: diagnostic.elapsed_ms,
            cache_ttl_secs: diagnostic.cache_ttl_secs,
            server: diagnostic.server,
            interface: interface.map(str::to_owned),
            addresses,
            steps: diagnostic.steps,
        })
    }

    pub fn geoip_lookup(&self, ip: std::net::IpAddr) -> crate::runtime::ControlGeoIpLookup {
        let snap = self.state.load();
        crate::runtime::http_api::context::geoip_lookup(&snap.geoip, ip)
    }

    pub async fn virtual_ip_lookup(
        &self,
        query: &str,
    ) -> Result<crate::runtime::ControlVirtualIpLookup> {
        let snap = self.state.load_full();
        let (query, enabled, entries) = snap.dns.virtual_ip_entries(query).await?;
        Ok(crate::runtime::ControlVirtualIpLookup {
            schema_version: crate::runtime::CONTROL_VIRTUAL_IP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            query,
            enabled,
            entries,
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

    /// Bounded DNS cache and record dump served by `GET /dns/cache`.
    pub async fn dns_cache(&self) -> Value {
        let snapshot = self.current();
        crate::runtime::http_api::context::dns_cache_value(&snapshot.dns, &snapshot.geoip).await
    }

    /// Milliseconds a probe query takes through the active resolver.
    pub async fn dns_delay_ms(&self) -> Result<u64, String> {
        self.current().dns.measure_delay().await
    }

    pub async fn test_dns_upstreams_http_api(&self) -> Result<Value> {
        let snap = self.current();
        Ok(Self::dns_upstream_test_response(
            snap.revision,
            snap.dns.probe_upstreams().await,
        ))
    }

    pub async fn test_encrypted_dns_upstreams_http_api(&self) -> Result<Value> {
        let snap = self.current();
        Ok(Self::dns_upstream_test_response(
            snap.revision,
            snap.dns.probe_encrypted_upstreams().await,
        ))
    }

    pub async fn test_v4_router_http_api(&self) -> Value {
        let revision = self.current().revision;
        let router = match crate::runtime::network::v4_default_router() {
            Ok(router) => router,
            Err(error) => {
                return serde_json::json!({
                    "ok": false,
                    "revision": revision,
                    "error": error.to_string(),
                });
            }
        };
        match crate::runtime::network::ping_v4_router(router).await {
            Ok(ping) => serde_json::json!({
                "ok": true,
                "revision": revision,
                "router": router.to_string(),
                "ping": ping,
            }),
            Err(error) => serde_json::json!({
                "ok": false,
                "revision": revision,
                "router": router.to_string(),
                "error": error,
            }),
        }
    }

    pub async fn list_profile_names(&self) -> Vec<String> {
        let current = self.active_profile_path();
        let dir = current
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        tokio::task::spawn_blocking(move || {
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
        })
        .await
        .unwrap_or_default()
    }

    pub async fn switch_named_profile(&self, name: &str) -> Result<Value> {
        self.switch_named_profile_if_matches(name, None).await
    }

    pub async fn switch_named_profile_if_matches(
        &self,
        name: &str,
        expected: Option<&Path>,
    ) -> Result<Value> {
        let _reload_guard = self.reload_lock.lock().await;
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        // Expand rulesets only after the candidate's remote include namespace is loaded.
        self.check_named_profile_source(name, false).await?;
        let next = self.resolve_named_profile(name)?;
        match self
            .reload_snapshot_with_provider_and_progress_locked(
                &next, false, false, false, None, None,
            )
            .await
        {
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
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": format!("{error:#}") }),
                );
                Err(error)
            }
        }
    }

    pub fn script_records(
        &self,
        script: Option<&str>,
        limit: usize,
    ) -> crate::runtime::ControlEvents {
        self.events.script_records(script, limit, false)
    }

    pub fn logbook_records(
        &self,
        script: Option<&str>,
        limit: usize,
    ) -> crate::runtime::ControlEvents {
        self.events.script_records(script, limit, true)
    }

    pub async fn encryption_benchmark(&self, size_mib: u16) -> Result<Value> {
        ensure!(
            (1..=1024).contains(&size_mib),
            "data_size_mib must be 1-1024"
        );
        super::encryption_benchmark::run(size_mib).await
    }
}

fn feature_state(
    name: &str,
    label: &str,
    enabled: bool,
    mutable: bool,
    available: bool,
) -> crate::runtime::ControlFeature {
    crate::runtime::ControlFeature {
        name: name.into(),
        label: label.into(),
        enabled,
        mutable,
        available,
    }
}
