use super::*;
use crate::runtime::geoip;

mod gateway;
mod module_source;
pub(super) mod resource_refresh;
mod resources;

struct ReloadCacheTarget {
    profile_path: PathBuf,
    targeted_provider_refresh: bool,
}

enum SnapshotActivationReason {
    Profile { scheduled_provider_refresh: bool },
    Network,
}

/// A resource downloaded outside the reload lock, waiting to be staged into
/// the next cache generation. `text` is absent when there is nothing to stage.
#[derive(Clone)]
struct FetchedProvider {
    provider: ExternalProvider,
    text: Option<String>,
    database: Option<Vec<u8>>,
}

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

impl ControlPlane {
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

    /// Update this instance's network identity without reloading configuration sources.
    /// `None` returns identity discovery to the Core platform observer.
    pub async fn set_network_context(
        &self,
        network: Option<crate::profile::SubnetNetwork>,
    ) -> Result<crate::runtime::ControlStatus> {
        let _reload_guard = self.reload_lock.lock().await;
        let host_provided = network.is_some();
        let network = network.unwrap_or_else(crate::runtime::network::current);
        let changed = self.rebind_network_locked(network).await?;
        self.host_network_provided
            .store(host_provided, Ordering::Release);
        if changed {
            self.record_network_change("host-context", 0);
        }
        let status = self.status();
        let snapshot = self.state.load_full();
        drop(_reload_guard);
        if changed {
            snapshot
                .engine
                .warm_dynamic_policy_routes(Arc::clone(&snapshot.dns))
                .await;
        }
        Ok(status)
    }

    async fn rebind_network_locked(&self, network: crate::profile::SubnetNetwork) -> Result<bool> {
        let current = self.state.load_full();
        if current.network_context.as_deref() == Some(&network) {
            return Ok(false);
        }
        let _device_guard = self.device_lock.lock().await;
        let stores = self.current_stores();
        let candidate = current
            .with_network_context(
                network,
                &stores,
                &self.directories,
                self.conn_log.runtime_metrics(),
                self.transparent.reload_config.transparent_hijack_port,
            )
            .await?;
        let _editor_network_change = self.editor_network.begin_change();
        self.activate_snapshot_locked(
            current,
            candidate,
            stores,
            true,
            SnapshotActivationReason::Network,
        )
        .await?;
        let snap = self.state.load_full();
        snap.client_metadata.invalidate();
        Ok(true)
    }

    fn record_network_change(&self, source: &str, dns_cache_entries_removed: usize) {
        let events_total = self.network_change_events.fetch_add(1, Ordering::Relaxed) + 1;
        *self
            .last_network_change
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((unix_time_millis(), source.to_owned()));
        self.events.publish(
            "network.changed",
            serde_json::json!({
                "revision": self.state.load().revision,
                "source": source,
                "events_total": events_total,
                "dns_cache_entries_removed": dns_cache_entries_removed,
            }),
        );
        self.queue_script_event("network-changed", serde_json::json!({}));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        allow(dead_code)
    )]
    test_support_fn! {
        pub(crate) async fn handle_network_change(&self, source: &str) {
            self.handle_network_change_inner(source, false).await;
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) async fn handle_system_wake(&self, cancelled: usize, cutoff: u64, epoch: u64) {
        self.events.publish(
            "network.system-wake",
            serde_json::json!({
                "cancelled_connections": cancelled,
                "connection_cutoff": cutoff,
                "transport_epoch": epoch,
            }),
        );
        self.handle_network_change_inner("system-wake", true).await;
    }

    test_support_fn! {
        /// Reports that the virtual network interface stopped accepting packets
        /// and enhanced-mode capture was turned off as a result.
        #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
        pub(crate) fn report_tun_stopped(&self, cause: Option<&anyhow::Error>) {
            let error = cause.map(|error| format!("{error:#}"));
            warn!(
                error = error.as_deref().unwrap_or("unknown"),
                "virtual network interface stopped accepting packets; enhanced mode was turned off. {}",
                crate::runtime::embedded_tun::TUN_STOPPED_RECOVERY
            );
            self.events.publish(
                "capture.tun-stopped",
                serde_json::json!({
                    "error": error,
                    "recovery": crate::runtime::embedded_tun::TUN_STOPPED_RECOVERY,
                }),
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    async fn handle_network_change_inner(&self, source: &str, system_wake: bool) {
        #[cfg(target_os = "macos")]
        crate::runtime::capture::peer_host::HostPassthrough::for_metrics(
            &self.conn_log.runtime_metrics(),
        )
        .invalidate();
        let _editor_network_change = self.editor_network.begin_change();
        #[cfg(any(target_os = "macos", windows))]
        let capture_refresh = match self.refresh_capture_network().await {
            Ok(refresh) => refresh,
            Err(error) => {
                warn!(error = %error, "TUN capture path refresh failed; retaining previous physical binding");
                None
            }
        };
        // Discard a background read that raced with the physical outlet refresh.
        #[cfg(target_os = "macos")]
        crate::runtime::capture::peer_host::HostPassthrough::for_metrics(
            &self.conn_log.runtime_metrics(),
        )
        .invalidate();
        let rebound = {
            let _reload_guard = self.reload_lock.lock().await;
            if self.host_network_provided.load(Ordering::Acquire) {
                false
            } else {
                match self
                    .rebind_network_locked(crate::runtime::network::current())
                    .await
                {
                    Ok(changed) => changed,
                    Err(error) => {
                        warn!(%error, "network context update failed; retaining previous snapshot");
                        false
                    }
                }
            }
        };
        let snap = self.state.load_full();
        let dns_cache_entries_removed = snap.dns.invalidate_network_state().await;
        if system_wake {
            snap.engine.invalidate_after_system_wake().await;
        } else {
            snap.engine.invalidate_network_state().await;
        }
        snap.client_metadata.invalidate();
        if rebound {
            snap.engine
                .warm_dynamic_policy_routes(Arc::clone(&snap.dns))
                .await;
        }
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
        #[cfg(any(target_os = "macos", windows))]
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
        self.queue_script_event("network-changed", serde_json::json!({}));
        info!(
            source,
            events_total, dns_cache_entries_removed, "network change invalidated runtime state"
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(super) async fn refresh_capture_network(&self) -> Result<Option<(String, String, bool)>> {
        if self.transparent.routes.is_none()
            && !self
                .transparent
                .gateway_config()
                .is_some_and(|config| config.helper_tun_plan().is_some())
        {
            return Ok(None);
        }
        let next_name = crate::runtime::network::default_route_interface()
            .context("detect physical interface after network change")?;
        let next_binding = crate::runtime::outbound::InterfaceBinding::new(
            &next_name,
            false,
            self.transparent.routes.is_some(),
        )
        .context("configure TUN outbound interface binding")?;
        #[cfg(target_os = "macos")]
        crate::runtime::capture::peer_host::HostPassthrough::for_metrics(
            &self.conn_log.runtime_metrics(),
        )
        .set_physical(Some(next_binding));

        let _reload_guard = self.reload_lock.lock().await;
        let _device_guard = self.device_lock.lock().await;
        let current_config = self
            .transparent
            .gateway_config()
            .context("TUN network refresh lost its gateway config")?;
        let previous_binding = current_config
            .outbound_interface()
            .context("TUN network refresh lost its physical binding")?;
        let previous_name = previous_binding.name().to_string();
        let current = self.state.load_full();
        let gateway = current
            .gateway
            .as_ref()
            .context("TUN network refresh lost its gateway policy")?;
        let next_dns = if let Some(context) = current_config.capture_dns() {
            Some((
                context,
                crate::runtime::dns::CaptureDnsContext::capture(next_binding).await?,
            ))
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        if let Some(routes) = &self.transparent.routes {
            routes
                .lock()
                .map_err(|_| anyhow::anyhow!("TUN route manager lock is poisoned"))?
                .rebind(&current.profile, gateway.plan(), &next_name)
                .context("rebind macOS TUN route plan")?;
        }
        #[cfg(windows)]
        let _ = gateway;

        // DHCP/network changes can replace DNS without changing the interface.
        let dns_changed = next_dns.is_some_and(|(context, next)| context.rebind(next));
        if dns_changed {
            info!(interface = %next_name, "TUN system DNS snapshot refreshed");
        }
        if self.transparent.routes.is_none() && previous_binding == next_binding {
            return Ok(Some((previous_name, next_name, false)));
        }
        let mut next_config = current_config
            .as_ref()
            .clone()
            .with_outbound_interface(Some(next_binding));
        if let Some(mut plan) = current_config.helper_tun_plan().cloned() {
            plan.physical_interface = next_name.clone();
            next_config = next_config.with_helper_tun_plan(Some(plan));
        }
        if previous_binding != next_binding && current_config.managed_gateway_enabled() {
            current_config.disable_managed_gateway();
            next_config = next_config.with_gateway_enabled(false)?;
            *self.transparent.gateway_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(
                "Gateway physical interface changed; enable gateway again after checking host forwarding".into()
            );
        }

        current.engine.update_capture_interface(Some(next_binding));
        self.transparent
            .gateway_config
            .store(Some(Arc::new(next_config)));
        let changed = previous_binding != next_binding;
        if changed {
            info!(
                previous_interface = %previous_name,
                interface = %next_name,
                "TUN physical path rebound"
            );
        }
        Ok(Some((previous_name, next_name, changed)))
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
            cfg!(any(target_os = "linux", target_os = "macos", windows)),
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

    test_support_fn! {
        pub(crate) fn network_change_status(&self) -> crate::runtime::ControlNetworkChange {
            let last = self
                .last_network_change
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            crate::runtime::ControlNetworkChange {
                supported: cfg!(any(target_os = "linux", target_os = "macos", windows)),
                events_total: self.network_change_events.load(Ordering::Relaxed),
                last_changed_unix_ms: last.as_ref().map(|(changed_at, _)| *changed_at),
                last_source: last.map(|(_, source)| source),
            }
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
            core_version: Some(env!("CARGO_PKG_VERSION").into()),
            core_commit: option_env!("SPIKE_CORE_COMMIT").map(str::to_owned),
            app_version: option_env!("SPIKE_MAC_VERSION").map(str::to_owned),
            platform_os: Some(std::env::consts::OS.into()),
            platform_os_version: super::platform::details().os_version.clone(),
            platform_arch: Some(std::env::consts::ARCH.into()),
            device_model: super::platform::details().device_model.clone(),
            groups: snap.engine.table().groups.len(),
            leaves: snap.engine.table().leaves.len(),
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
            dns_servers: snap
                .dns
                .config()
                .servers
                .iter()
                .map(ToString::to_string)
                .collect(),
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
            && let Ok(address) = mtproto.config.listen_addr()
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

    test_support_fn! {
        pub(super) fn temporary_rules(&self) -> Vec<crate::runtime::router::TemporaryRuleEntry> {
            self.state.load().router.temporary_rules()
        }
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

    pub async fn explain_route(
        &self,
        request: crate::runtime::ControlRouteExplainRequest,
    ) -> Result<crate::runtime::ControlRouteExplanation> {
        let host = request
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        anyhow::ensure!(
            !host.is_empty() && host.len() <= 253,
            "host must contain 1 to 253 bytes"
        );
        anyhow::ensure!(request.port > 0, "port must be greater than zero");
        let protocol = request.protocol.trim().to_ascii_uppercase();
        anyhow::ensure!(
            !protocol.is_empty()
                && protocol.len() <= 16
                && protocol
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "protocol must be a 1 to 16 character alphanumeric tag"
        );
        anyhow::ensure!(
            request.in_port != Some(0),
            "in_port must be greater than zero"
        );
        anyhow::ensure!(
            request.source_port != Some(0),
            "source_port must be greater than zero"
        );
        for (name, value) in [
            ("tls_sni", &request.tls_sni),
            ("http_host", &request.http_host),
        ] {
            if let Some(value) = value {
                anyhow::ensure!(
                    !value.is_empty() && value.len() <= 253 && !value.chars().any(char::is_control),
                    "{name} must be a non-empty host of at most 253 bytes"
                );
            }
        }
        if let Some(name) = request.source_device.as_deref() {
            crate::profile::validate_device_name(name)?;
        }
        let source_mac = request
            .source_mac
            .as_deref()
            .map(|mac| {
                crate::profile::normalize_mac_address(mac).context("invalid client MAC address")
            })
            .transpose()?;

        let snap = self.state.load_full();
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
            tls_sni: request.tls_sni.clone(),
            http_host: request.http_host.clone(),
            source_mac: source_mac.clone(),
            source_device: request.source_device.clone(),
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
        let source = snap.router.rule_source(&detail);
        let matched_rule = crate::runtime::ControlMatchedRule {
            id: if let Some(id) = detail.temporary_rule_id {
                format!("{}#{id}", detail.rule_type)
            } else {
                detail.rule_index.map_or_else(
                    || "DEFAULT".into(),
                    |index| format!("{}#{index}", detail.rule_type),
                )
            },
            kind: detail.rule_type,
            index: detail.rule_index,
            temporary_rule_id: detail.temporary_rule_id,
            value: detail.rule_value,
            resolved_ip: detail.resolved_ip.and_then(|ip| ip.parse().ok()),
            source,
        };
        Ok(crate::runtime::ControlRouteExplanation {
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
                tls_sni: request.tls_sni,
                http_host: request.http_host,
                source_mac,
                source_device: request.source_device,
                process_name: request.process_name,
                process_path: request.process_path,
                process_cgroup: request.process_cgroup,
            },
            matched_rule,
            rule_policy: detail.policy,
            resolution,
        })
    }

    pub async fn http_probe(
        &self,
        request: crate::runtime::ControlHttpProbeRequest,
    ) -> Result<crate::runtime::ControlHttpProbe> {
        anyhow::ensure!(request.url.len() <= 4096, "probe URL is too long");
        crate::runtime::group::validate_probe_url(&request.url)?;
        let url = reqwest::Url::parse(&request.url)?;
        let host = url.host_str().context("probe URL has no host")?;
        let port = url
            .port_or_known_default()
            .context("probe URL has no port")?;
        let timeout_seconds = request.timeout_seconds.unwrap_or(4);
        anyhow::ensure!(
            (1..=30).contains(&timeout_seconds),
            "probe timeout must be between 1 and 30 seconds"
        );
        let snap = self.state.load_full();
        let (policy, matched_rule) = if let Some(policy) = request.policy {
            anyhow::ensure!(
                !policy.trim().is_empty() && policy.len() <= 256,
                "probe policy must contain 1 to 256 bytes"
            );
            let resolution = snap.engine.explain_policy(&policy, host, "TCP").await;
            anyhow::ensure!(
                resolution.error.is_none(),
                "{}",
                resolution.error.unwrap_or_default()
            );
            (policy, None)
        } else {
            let explanation = self
                .explain_route(crate::runtime::ControlRouteExplainRequest {
                    host: host.to_string(),
                    port,
                    protocol: "TCP".into(),
                    source_ip: None,
                    source_port: None,
                    in_port: None,
                    destination_ip: None,
                    user_agent: Some(crate::runtime::group::HTTP_PROBE_USER_AGENT.into()),
                    url: Some(request.url.clone()),
                    tls_sni: None,
                    http_host: None,
                    source_mac: None,
                    source_device: None,
                    process_name: None,
                    process_path: None,
                    process_cgroup: None,
                })
                .await?;
            anyhow::ensure!(
                explanation.resolution.error.is_none(),
                "{}",
                explanation.resolution.error.unwrap_or_default()
            );
            (explanation.rule_policy, Some(explanation.matched_rule))
        };
        let result = tokio::time::timeout(
            Duration::from_secs(timeout_seconds),
            crate::runtime::group::http_probe_once(
                &snap.engine,
                &policy,
                &request.url,
                Arc::clone(&snap.dns),
            ),
        )
        .await;
        let (status, latency_ms, headers, error, error_code) = match result {
            Ok(Ok((status, latency_ms, headers))) => {
                (Some(status), Some(latency_ms), headers, None, None)
            }
            Ok(Err(error)) => (
                None,
                None,
                Vec::new(),
                Some(format!("{error:#}")),
                crate::runtime::user_error::status_error_code(&error),
            ),
            Err(_) => (
                None,
                None,
                Vec::new(),
                Some("probe timed out".into()),
                Some(
                    crate::runtime::user_error::codes::NET_TIMEOUT
                        .code
                        .to_owned(),
                ),
            ),
        };
        Ok(crate::runtime::ControlHttpProbe {
            schema_version: crate::runtime::CONTROL_HTTP_PROBE_SCHEMA_VERSION,
            ok: error.is_none(),
            url: request.url,
            policy,
            matched_rule,
            status,
            latency_ms,
            headers,
            error,
            error_code,
        })
    }

    pub async fn metrics(&self) -> crate::runtime::ControlMetrics {
        let snap = self.state.load_full();
        let connections = self.conn_log.metrics().await;
        let runtime_metrics = self.conn_log.runtime_metrics();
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
            policy_traffic_totals: self.conn_log.policy_traffic_totals().await,
            ip_rewrite: runtime_metrics.ip_rewrite_snapshot(),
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

    test_support_fn! {
        pub(crate) async fn surge_metrics(&self) -> String {
            let metrics = self.metrics().await;
            let active_bans = self
                .security_bans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active(Instant::now())
                .len();
            super::compatible_prometheus_metrics(
                &metrics,
                performance::physical_footprint_bytes(),
                active_bans,
                &self.conn_log.runtime_metrics().interface_traffic_snapshot(),
            )
        }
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

    /// Active `[Rule]` declarations with hits aggregated across expanded sets.
    pub fn rule_declarations(&self) -> crate::runtime::ControlRuleDeclarations {
        let snap = self.state.load();
        let temporary_count = snap.router.temporary_rule_count();
        let (_, temporary_generation, temporary_rules) =
            snap.router.rule_usage_page(0, temporary_count);
        let display_value = |value: &str| {
            if crate::runtime::provider::remote_cache::looks_like_url(value) {
                crate::runtime::provider::remote_cache::display_remote_resource(value)
            } else {
                value.to_string()
            }
        };
        let rules = snap
            .router
            .rule_declaration_usage()
            .map(|(declaration, hits)| {
                let rule = declaration.rule();
                crate::runtime::ControlRuleDeclaration {
                    rule: Self::display_control_rule(&declaration.raw),
                    rule_type: rule
                        .as_ref()
                        .map(|rule| rule.rtype.clone())
                        .unwrap_or_default(),
                    value: rule
                        .as_ref()
                        .and_then(|rule| rule.value.as_deref())
                        .map(display_value),
                    policy: rule.and_then(|rule| rule.policy),
                    line: declaration.line,
                    file: declaration
                        .file
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    modifiers: crate::profile::parse_rule_definition(&declaration.raw)
                        .map(|definition| definition.modifiers)
                        .unwrap_or_default(),
                    expanded_rules: declaration.rules.len(),
                    hits,
                }
            })
            .collect();
        crate::runtime::ControlRuleDeclarations {
            schema_version: crate::runtime::CONTROL_RULE_DECLARATIONS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            temporary_generation,
            temporary_rules: temporary_rules
                .into_iter()
                .map(|mut entry| {
                    entry.rule = Self::display_control_rule(&entry.rule);
                    entry
                })
                .collect(),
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
    ) -> tokio::sync::broadcast::Receiver<Arc<crate::runtime::ControlEvent>> {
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

    pub(crate) fn queue_script_event(&self, name: &'static str, data: Value) {
        let snapshot = self.state.load_full();
        if !snapshot.scripts.has_event(name) {
            return;
        }
        if self
            .script_event_sender
            .try_send(crate::runtime::snapshot::ScriptEvent {
                name,
                data,
                snapshot,
            })
            .is_err()
        {
            warn!(
                event = name,
                "script event queue unavailable; event dropped"
            );
        }
    }

    test_support_fn! {
        pub(crate) fn take_script_events(
            &self,
        ) -> tokio::sync::mpsc::Receiver<crate::runtime::snapshot::ScriptEvent> {
            self.script_event_receiver
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
                .expect("script scheduler starts once")
        }
    }

    /// Profile path the plane currently treats as active.
    #[doc(hidden)]
    pub fn active_profile_path(&self) -> PathBuf {
        self.active_profile
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub(super) fn script_control_plane(&self) -> Option<Weak<ControlPlane>> {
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
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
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

    test_support_fn! {
        #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
        pub(crate) async fn call_surge_http_api(
            self: &Arc<Self>,
            method: &str,
            path: &str,
            body: Value,
        ) -> Result<Value> {
            self.dispatch_http_api(method, path, body).await
        }
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    async fn dispatch_http_api(
        self: &Arc<Self>,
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
                match self.set_feature_enabled(name, requested).await {
                    Ok(enabled) => Ok(serde_json::json!({ "enabled": enabled })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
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
                let include_external = crate::runtime::http_api::context::http_api_flag(
                    http_api_param(&body, &query, "include_external"),
                );
                Ok(self.policies_http_api(include_external).await)
            }
            ("GET", "/policies/detail") => {
                let Some(policy_name) = http_api_param(&body, &query, "policy_name") else {
                    return Ok(control_error_value("policy_name is required"));
                };
                Ok(self.surge_policy_detail(&policy_name).await)
            }
            ("POST", "/policies/test") => self.test_policies_http_api(&body).await,
            ("POST", "/policies/test-udp") => self.test_policy_udp_http_api(&body).await,
            ("POST", "/policies/test-all-udp") => self.test_all_policies_udp_http_api().await,
            ("POST", "/policies/test-nat-type") => self.test_policy_nat_type_http_api(&body).await,
            ("POST", "/policies/test-external-ip") => {
                self.test_policy_external_ip_http_api(&body).await
            }
            ("POST", "/network/test-external-ip") => self.test_external_ip_http_api(&body).await,
            ("POST", "/network/test-nat-type") => self.test_nat_type_http_api(&body).await,
            ("POST", "/network/test-dns") => self.test_dns_upstreams_http_api().await,
            ("POST", "/network/test-encrypted-dns") => {
                self.test_encrypted_dns_upstreams_http_api().await
            }
            ("POST", "/network/test-v4-router") => Ok(self.test_v4_router_http_api().await),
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
            ("GET", "/profiles/current") => self.surge_current_profile(&query).await,
            ("GET", "/profiles") => Ok(self.surge_profile_list().await),
            ("POST", "/profiles/switch") => self.surge_profile_switch(&body).await,
            ("POST", "/profiles/check") => Ok(self.surge_profile_check(&body).await),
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
            ("GET", "/dns") => Ok(self.dns_cache().await),
            ("GET", "/metrics") => Ok(Value::String(self.surge_metrics().await)),
            ("GET", "/external_resources") => Ok(self.surge_external_resources()),
            ("POST", "/external_resources/update") => {
                let key = match super::external_resources::resource_key(&body) {
                    Ok(key) => key,
                    Err(error) => return Ok(control_error_value(error)),
                };
                match self.surge_external_resources_update(key).await {
                    Ok(value) => Ok(value),
                    Err(error) => Ok(control_error_value(error.to_string())),
                }
            }
            ("GET", "/geoip") => {
                let Some(ip) = http_api_param(&body, &query, "ip") else {
                    return Ok(control_error_value("ip is required"));
                };
                match self.surge_geoip_lookup(&ip) {
                    Ok(value) => Ok(value),
                    Err(error) => Ok(control_error_value(error.to_string())),
                }
            }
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
            ("POST", "/stop") => Ok(self.request_stop()),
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

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(super) fn spike_feature_enabled(&self, name: &str) -> Option<bool> {
        self.feature_states()
            .into_iter()
            .find(|feature| feature.name == name)
            .map(|feature| feature.enabled)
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
            || !snap.http_inspect.map_local.is_empty();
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
                snap.scripts.enabled() && !snap.scripts.definitions().is_empty(),
                true,
                !snap.scripts.definitions().is_empty(),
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
                snap.scripts.set_rewrite_enabled(enabled);
                enabled && self.feature_available("rewrite")
            }
            "scripting" => {
                if enabled && snap.scripts.definitions().is_empty() {
                    bail!("no scripts are configured in the active profile");
                }
                snap.scripts.set_enabled(enabled);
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
                snap.scripts.set_capture_enabled(enabled);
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

    fn feature_available(&self, name: &str) -> bool {
        self.feature_states()
            .into_iter()
            .find(|feature| feature.name == name)
            .is_some_and(|feature| feature.available)
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(super) fn spike_feature_value(&self, name: &str) -> Result<Value> {
        let Some(enabled) = self.spike_feature_enabled(name) else {
            bail!("unsupported $httpAPI feature `{name}`");
        };
        Ok(serde_json::json!({ "enabled": enabled }))
    }

    pub(super) async fn surge_policy_detail(&self, policy_name: &str) -> Value {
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

    pub(super) async fn surge_policy_group_test_results(&self) -> Value {
        let groups = self.list_groups().await;
        crate::runtime::http_api::context::group_test_results_value(groups.groups)
    }

    pub(super) async fn surge_policy_group_test(&self, group: &str) -> Value {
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

    pub(super) async fn surge_requests(&self, active: bool) -> Value {
        if active {
            let (_sequence, live) = self.conn_log.snapshot_live().await;
            serde_json::json!({ "requests": live })
        } else {
            let (_sequence, recent) = self.conn_log.snapshot_recent().await;
            serde_json::json!({ "requests": recent })
        }
    }

    pub(super) async fn surge_request_kill(&self, id: u64) -> Value {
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

    pub(super) fn surge_events(&self, query: &BTreeMap<String, String>) -> Value {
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

    pub(super) fn surge_rules(&self) -> Value {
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
                        "rule": Self::display_control_rule(value),
                    }));
                }
            }
        }
        serde_json::json!({
            "rules": rules,
            "rule_count": snap.router.rule_count(),
        })
    }

    pub(super) fn display_control_rule(value: &str) -> String {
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
                let displayed =
                    crate::runtime::provider::remote_cache::display_remote_resource(candidate);
                let displayed =
                    prefix.map_or(displayed.clone(), |key| format!("{key}={displayed}"));
                quote.map_or(displayed.clone(), |quote| {
                    format!("{quote}{displayed}{quote}")
                })
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    pub(super) async fn surge_traffic(&self) -> Value {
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

    pub(super) fn surge_log_level(&self, level: &str) -> Value {
        let Some(level) = crate::runtime::general::LogLevel::parse(level) else {
            return control_error_value("level must be verbose, info, notify, or warning");
        };
        match self
            .log_filter
            .reload(tracing_subscriber::EnvFilter::new(level.env_filter()))
        {
            Ok(()) => {
                crate::runtime::observability::subscriber::set_runtime_log_verbose(
                    level == crate::runtime::general::LogLevel::Verbose,
                );
                serde_json::json!({ "ok": true, "level": level.env_filter() })
            }
            Err(error) => control_error_value(format!("failed to update log level: {error}")),
        }
    }

    pub async fn set_outbound(
        &self,
        request: crate::runtime::ControlOutboundRequest,
    ) -> Result<crate::runtime::ControlOutbound> {
        let _outbound_guard = self.outbound_lock.lock().await;
        self.set_outbound_locked(request)
    }

    pub async fn set_global_policy(
        &self,
        policy: String,
    ) -> Result<crate::runtime::ControlOutbound> {
        let _outbound_guard = self.outbound_lock.lock().await;
        let (mode, _) = self.state.load().router.outbound_mode();
        self.set_outbound_locked(crate::runtime::ControlOutboundRequest {
            mode,
            policy: Some(policy),
        })
    }

    fn set_outbound_locked(
        &self,
        request: crate::runtime::ControlOutboundRequest,
    ) -> Result<crate::runtime::ControlOutbound> {
        let snapshot = self.state.load();
        let response = crate::runtime::http_api::context::apply_outbound_request(
            &snapshot.router,
            &snapshot.engine,
            request,
        )?;
        self.events.publish("outbound.changed", &response);
        Ok(response)
    }

    pub async fn reload(&self) -> Result<crate::runtime::ControlReload> {
        self.reload_if_profile_matches(None).await
    }

    pub async fn reload_if_profile_matches(
        &self,
        expected: Option<&Path>,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        match self.reload_snapshot_locked(false, false, false).await {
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

    test_support_fn! {
        #[cfg(any(target_os = "macos", windows))]
        pub(crate) async fn set_embedded_tun_gateway(
            &self,
            config: Option<GatewayRuntimeConfig>,
        ) -> Result<()> {
            let _reload_guard = self.reload_lock.lock().await;
            if config.is_none()
                && let Some(previous) = self.transparent.gateway_config()
            {
                previous.disable_managed_gateway();
            }
            self.set_embedded_tun_gateway_locked(config).await
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn set_embedded_tun_gateway_locked(
        &self,
        config: Option<GatewayRuntimeConfig>,
    ) -> Result<()> {
        let previous = self.transparent.gateway_config();
        self.transparent.gateway_config.store(config.map(Arc::new));
        if let Err(error) = self.reload_snapshot_locked(false, false, true).await {
            self.transparent.gateway_config.store(previous);
            return Err(error.context("apply engine TUN gateway configuration"));
        }
        // A freshly attached plan must describe the active profile; otherwise
        // the host would restart Enhanced Mode with the same stale plan forever.
        if self.state.load().capture_restart_required() {
            self.transparent.gateway_config.store(previous);
            let restored = self.reload_snapshot_locked(false, false, true).await;
            let error = anyhow::anyhow!(
                "TUN capture plan does not match the active profile; prepare it again"
            );
            return Err(match restored {
                Ok(_) => error,
                Err(restore) => error.context(format!("restore previous capture: {restore:#}")),
            });
        }
        Ok(())
    }

    pub async fn preview_reload(&self) -> crate::runtime::ControlReloadPreview {
        let _reload_guard = self.reload_lock.lock().await;
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let Some(revision) = current.revision.checked_add(1) else {
            return invalid_reload_preview(current.revision, "revision_exhausted", None);
        };
        let runtime_metrics = self.conn_log.runtime_metrics();
        let profile_path = self.active_profile_path();
        let stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &stores,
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
                editor_source_directories: None,
                retain_profile_documents: false,
                refresh_geoip: false,
                cache_generation: None,
                provider_refresh_progress: None,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: Some(&current.geoip),
                reuse_script_store: None,
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir: None,
                module_source_overrides: None,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await;
        let candidate = match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                return invalid_reload_preview(current.revision, "invalid_candidate", Some(&error));
            }
        };
        let changes = match reload_changes(&current, &candidate, &self.transparent.reload_config) {
            Ok(changes) => changes,
            Err(error) => {
                return invalid_reload_preview(current.revision, "invalid_candidate", Some(&error));
            }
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

    pub(super) fn external_provider_inventory(
        &self,
        snap: &RuntimeSnapshot,
    ) -> Vec<ExternalProvider> {
        let base_dir = snap.profile_path.parent().unwrap_or_else(|| Path::new("."));
        let mut providers = list_external_providers(
            &snap.ruleset_resources,
            snap.engine.table(),
            &self.directories.cache_dir,
            base_dir,
            &snap.remote_include_resources,
            snap.scripts.definitions(),
            &snap.ruleset_source_references,
        );
        providers.extend(crate::runtime::provider::refresh::list_geodata_providers(
            &snap.general,
            &snap.geoip,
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

    pub(super) fn touch_provider_cache(&self, provider: &ExternalProvider) {
        if provider.source_kind != "remote" || provider.geodata_database().is_some() {
            return;
        }
        let (cache_dir, namespace) = match provider.type_name.as_str() {
            "policy-group" => (self.directories.cache_dir.join("policy-path"), ""),
            "include" => (self.directories.cache_dir.clone(), "include"),
            "script" => (self.directories.cache_dir.clone(), "scripts"),
            _ => (self.directories.cache_dir.clone(), "ruleset"),
        };
        let _ = crate::runtime::provider::remote_cache::touch_cache_mtime(
            &cache_dir,
            namespace,
            &provider.source,
        );
    }

    /// Download one resource without holding the reload lock or a cache
    /// generation. Databases are replaced in place; other remote resources are
    /// returned so the caller can stage them into the next generation.
    async fn fetch_external_provider(
        &self,
        provider: &ExternalProvider,
    ) -> Result<FetchedProvider> {
        let mut fetched = FetchedProvider {
            provider: provider.clone(),
            text: None,
            database: None,
        };
        if let Some(database) = provider.geodata_database() {
            if provider.source_kind != "remote" {
                geoip::GeoDb::open(Path::new(&provider.source))?;
                return Ok(fetched);
            }
            let snap = self.current();
            let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                Arc::clone(&snap.geoip),
            );
            let name = match database {
                crate::runtime::ControlGeodataDatabase::Country => "GeoLite2-Country.mmdb",
                crate::runtime::ControlGeodataDatabase::Asn => "GeoLite2-ASN.mmdb",
            };
            fetched.database = Some(
                geoip::fetch_database_contents(&provider.source, name, &policy)
                    .await
                    .context("update selected geodata database")?,
            );
            return Ok(fetched);
        }
        if provider.source_kind != "remote" {
            // Local files are re-read during the subsequent reload.
            return Ok(fetched);
        }
        let snap = self.current();
        let base_dir = self
            .profile_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let mut fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        fetch_policy.pinned_cache = true;
        let interval = Duration::from_secs(provider.update_interval_seconds.max(1));
        let (cache_dir, namespace, resource_kind) =
            Self::provider_cache_location(provider, &self.directories.cache_dir);
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            // Nothing is written here; the path only keys concurrent fetches.
            cache_dir,
            force_refresh: true,
            cache_only: false,
            allow_stale_on_error: false,
            cache_writes: false,
            ..Default::default()
        };
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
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
                crate::runtime::provider::remote_cache::display_remote_resource(&provider.source)
            )
        })?;
        if provider.type_name == "policy-group"
            && crate::runtime::provider::policy_path::policy_list_is_malformed(&text)
        {
            anyhow::bail!(
                "provider {} returned a malformed policy list from {}",
                provider.id,
                crate::runtime::provider::remote_cache::display_remote_resource(&provider.source)
            );
        }
        fetched.text = Some(text);
        Ok(fetched)
    }

    fn provider_cache_location(
        provider: &ExternalProvider,
        cache_root: &Path,
    ) -> (PathBuf, &'static str, &'static str) {
        match provider.type_name.as_str() {
            "policy-group" => (cache_root.join("policy-path"), "", "policy-path"),
            "include" => (cache_root.to_path_buf(), "include", "include"),
            "script" => (cache_root.to_path_buf(), "scripts", "script"),
            _ => (cache_root.to_path_buf(), "ruleset", "ruleset"),
        }
    }

    async fn stage_fetched_providers(
        fetched: &[FetchedProvider],
        cache_generation: &Arc<crate::runtime::provider::cache_generation::CacheGeneration>,
    ) -> Result<()> {
        for fetched in fetched {
            let Some(text) = fetched.text.as_deref() else {
                continue;
            };
            let (cache_dir, namespace, _) =
                Self::provider_cache_location(&fetched.provider, cache_generation.directory());
            crate::runtime::provider::remote_cache::write_staged_cache_entry(
                cache_generation,
                &cache_dir,
                namespace,
                &fetched.provider.source,
                text.as_bytes(),
            )
            .await?;
        }
        Ok(())
    }

    fn geodata_sources<'a>(
        snap: &'a RuntimeSnapshot,
        cache_root: &Path,
    ) -> Vec<(crate::runtime::ControlGeodataDatabase, &'a str, Duration)> {
        crate::runtime::provider::refresh::geodata_refresh_after(
            cache_root,
            (
                snap.general.geoip_maxmind_url.as_deref(),
                snap.geoip.loaded(),
            ),
            (
                snap.general.asn_maxmind_url.as_deref(),
                snap.geoip.asn_database_info().is_some(),
            ),
            !snap.general.disable_geoip_db_auto_update,
        )
    }

    test_support_fn! {
        #[cfg(feature = "test-support")]
        pub(super) async fn refresh_providers(
            &self,
            force_refresh: bool,
            progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
        ) -> Result<crate::runtime::ControlReload> {
            self.reload_snapshot_with_progress(true, force_refresh, false, progress)
                .await
        }
    }

    #[cfg(feature = "test-support")]
    async fn reload_snapshot_with_progress(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        self.reload_snapshot_with_provider_and_progress_locked(
            &self.active_profile_path(),
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            None,
            progress,
        )
        .await
    }

    test_support_fn! {
        pub(super) async fn reload_snapshot_locked(
            &self,
            scheduled_provider_refresh: bool,
            force_provider_refresh: bool,
            provider_cache_only: bool,
        ) -> Result<crate::runtime::ControlReload> {
            self.reload_snapshot_with_provider_locked(
                scheduled_provider_refresh,
                force_provider_refresh,
                provider_cache_only,
                None,
            )
            .await
        }
    }

    async fn reload_snapshot_with_provider_locked(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        provider: Option<&FetchedProvider>,
    ) -> Result<crate::runtime::ControlReload> {
        self.reload_snapshot_with_provider_and_progress_locked(
            &self.active_profile_path(),
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            provider,
            None,
        )
        .await
    }

    async fn reload_snapshot_with_provider_and_progress_locked(
        &self,
        profile_path: &Path,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        provider: Option<&FetchedProvider>,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
    ) -> Result<crate::runtime::ControlReload> {
        let cache_generation = Arc::new(
            crate::runtime::provider::cache_generation::CacheGeneration::begin(
                &self.directories.cache_dir,
            )
            .await?,
        );
        if let Some(provider) = provider {
            Self::stage_fetched_providers(std::slice::from_ref(provider), &cache_generation)
                .await?;
        }
        self.reload_snapshot_with_cache_generation_locked(
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            ReloadCacheTarget {
                profile_path: profile_path.to_path_buf(),
                targeted_provider_refresh: provider.is_some(),
            },
            progress,
            cache_generation,
        )
        .await
    }

    test_support_fn! {
        pub(super) async fn reload_managed_profile_locked(
            &self,
            profile_path: &Path,
            url: &str,
            text: &str,
        ) -> Result<crate::runtime::ControlReload> {
            let cache_generation = Arc::new(
                crate::runtime::provider::cache_generation::CacheGeneration::begin(
                    &self.directories.cache_dir,
                )
                .await?,
            );
            crate::runtime::provider::remote_cache::write_staged_cache_entry(
                &cache_generation,
                cache_generation.directory(),
                "managed-profile",
                url,
                text.as_bytes(),
            )
            .await?;
            self.reload_snapshot_with_cache_generation_locked(
                false,
                false,
                false,
                ReloadCacheTarget {
                    profile_path: profile_path.to_path_buf(),
                    targeted_provider_refresh: false,
                },
                None,
                cache_generation,
            )
            .await
        }
    }

    async fn reload_snapshot_with_cache_generation_locked(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        target: ReloadCacheTarget,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
        cache_generation: Arc<crate::runtime::provider::cache_generation::CacheGeneration>,
    ) -> Result<crate::runtime::ControlReload> {
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let revision = current
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let ReloadCacheTarget {
            profile_path,
            targeted_provider_refresh,
        } = target;
        let current_stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let same_profile = current_stores.is_profile(&profile_path).await;
        if !same_profile
            && let Err(error) =
                crate::runtime::provider::managed_profile::recover_interrupted_managed_update(
                    &profile_path,
                    &self.directories.cache_dir,
                )
                .await
        {
            warn!(error = %error, "managed profile recovery failed");
        }
        let candidate_stores = if same_profile {
            current_stores
        } else {
            Arc::new(
                RuntimeStores::open_for_reload(&profile_path, &self.directories.state_dir).await,
            )
        };
        let candidate = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &candidate_stores,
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
                editor_source_directories: None,
                retain_profile_documents: self.embedded_host,
                refresh_geoip: scheduled_provider_refresh && !targeted_provider_refresh,
                cache_generation: Some(&cache_generation),
                provider_refresh_progress: progress,
                require_complete_policy_paths: scheduled_provider_refresh
                    && !targeted_provider_refresh,
                activate_runtime_state: true,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                reuse_script_store: Some(current.scripts.persistent_store()),
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir: None,
                module_source_overrides: None,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await;
        let snap = match candidate {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.record_provider_load_outcomes(
                    &current,
                    cache_generation.provider_loads().take(),
                    true,
                );
                return Err(error);
            }
        };
        if let Err(error) = snap.prepare_remote_cache().await {
            self.record_provider_load_outcomes(&current, snap.take_provider_load_outcomes(), true);
            return Err(error).context("prepare remote resource caches");
        }
        self.activate_prepared_snapshot_locked(
            current,
            snap,
            candidate_stores,
            same_profile,
            scheduled_provider_refresh,
        )
        .await
    }

    // Callers retain the reload and device locks through preparation and activation.
    test_support_fn! {
        pub(super) async fn activate_prepared_snapshot_locked(
            &self,
            current: Arc<RuntimeSnapshot>,
            snap: Arc<RuntimeSnapshot>,
            candidate_stores: Arc<RuntimeStores>,
            same_profile: bool,
            scheduled_provider_refresh: bool,
        ) -> Result<crate::runtime::ControlReload> {
            let previous = Arc::clone(&current);
            let generation = snap.provider_load_generation();
            let result = self
                .activate_snapshot_locked(
                    current,
                    snap,
                    candidate_stores,
                    same_profile,
                    SnapshotActivationReason::Profile {
                        scheduled_provider_refresh,
                    },
                )
                .await;
            if result.is_err()
                && let Some(generation) = generation
            {
                self.record_provider_load_outcomes(
                    &previous,
                    generation.provider_loads().take(),
                    true,
                );
            }
            result
        }
    }

    async fn activate_snapshot_locked(
        &self,
        current: Arc<RuntimeSnapshot>,
        mut snap: Arc<RuntimeSnapshot>,
        candidate_stores: Arc<RuntimeStores>,
        same_profile: bool,
        reason: SnapshotActivationReason,
    ) -> Result<crate::runtime::ControlReload> {
        ensure!(
            Arc::ptr_eq(&current, &self.state.load_full())
                && self.active_profile_path() == current.profile_path,
            "Prepared activation runtime changed"
        );
        let profile_path = snap.profile_path.clone();
        let activation_plan = super::reload::SnapshotActivationPlan::new(
            &current,
            &snap,
            &self.transparent.reload_config,
        )?;
        // Reject retained candidates before listener/network/cache side effects.
        let prepared = Arc::get_mut(&mut snap)
            .context("provider refresh candidate snapshot is unexpectedly shared")?;
        // Plan from the cache view this activation publishes, not the one it
        // replaces, so refreshed resources are not immediately due again.
        let cache_view = prepared
            .staged_cache_dir()
            .unwrap_or(&self.directories.cache_dir);
        if matches!(reason, SnapshotActivationReason::Profile { .. }) {
            prepared.provider_refresh = ProviderRefreshPlan::from_resources(
                &prepared.ruleset_resources,
                prepared.engine.table(),
                cache_view,
                &self.directories.cache_dir,
                (
                    prepared.general.geoip_maxmind_url.as_deref(),
                    prepared.geoip.loaded(),
                ),
                (
                    prepared.general.asn_maxmind_url.as_deref(),
                    prepared.geoip.asn_database_info().is_some(),
                ),
                !prepared.general.disable_geoip_db_auto_update,
            )
            .with_remote_includes(&prepared.remote_include_resources, cache_view)
            .with_scripts(prepared.scripts.definitions(), cache_view);
        }
        let super::reload::SnapshotActivationPlan {
            reload,
            current_plan,
            candidate_plan,
            current_mtproto_listen,
            candidate_mtproto_listen,
            candidate_startup,
            ..
        } = &activation_plan;
        let candidate_gateway = snap.gateway.as_ref();
        let mut routes_applied = false;
        if let Some(routes) = &self.transparent.routes {
            let gateway = candidate_gateway
                .as_ref()
                .context("TUN route reload lost its gateway policy")?;
            let profile = Arc::clone(&snap.profile);
            let gateway = gateway.plan().clone();
            run_blocking_manager(Arc::clone(routes), "TUN route manager", move |manager| {
                manager.reconcile(&profile, &gateway)
            })
            .await
            .context("apply reloaded TUN route plan")?;
            routes_applied = true;
        }
        let mut tproxy_applied = false;
        if let Some(tproxy) = &self.transparent.tproxy {
            let gateway = candidate_gateway
                .as_ref()
                .context("Linux TPROXY reload lost its gateway policy")?;
            let profile = Arc::clone(&snap.profile);
            let gateway = gateway.plan().clone();
            let result =
                run_blocking_manager(Arc::clone(tproxy), "Linux TPROXY manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("apply reloaded Linux TPROXY plan");
            if let Err(error) = result {
                let rollback = self
                    .rollback_reload_network(&current, false, routes_applied)
                    .await;
                return Err(reload_activation_failure(error, rollback));
            }
            tproxy_applied = true;
        }
        {
            let mut listeners = self.listeners.lock().await;
            let result = listeners
                .reconcile_with_http_auth(
                    candidate_plan.data_addrs(),
                    *candidate_mtproto_listen,
                    snap.port_forwarding.iter().cloned().collect(),
                    candidate_plan.http_listener_authentication(),
                )
                .await
                .context("migrate reusable listeners");
            if let Err(error) = result {
                let mut rollback = Vec::new();
                if let Err(rollback_error) = listeners
                    .reconcile_with_http_auth(
                        current_plan.data_addrs(),
                        *current_mtproto_listen,
                        current.port_forwarding.iter().cloned().collect(),
                        current_plan.http_listener_authentication(),
                    )
                    .await
                    .context("restore previous listeners")
                {
                    rollback.push(rollback_error);
                }
                drop(listeners);
                rollback.extend(
                    self.rollback_reload_network(&current, tproxy_applied, routes_applied)
                        .await,
                );
                return Err(reload_activation_failure(error, rollback));
            }
        }
        // Provider downloads are intentionally complete before taking this
        // short lock. Re-apply the latest persisted choices under the same
        // lock as the snapshot swap so a selection or avoidance update made
        // while the candidate was loading cannot be lost at activation.
        let (prev, selection_warnings) = {
            let _selection_guard = self.selection_lock.lock().await;
            let _outbound_guard = self.outbound_lock.lock().await;
            if same_profile {
                snap.engine
                    .inherit_compatible_group_state(&current.engine)
                    .await;
            }
            let fallback_policy = snap
                .router
                .inherit_outbound_mode(&current.router, snap.engine.table());
            let selection_warnings =
                apply_group_selections(&snap.engine, &candidate_stores.selection, Vec::new()).await;
            snap.engine
                .attach_connection_log(Arc::clone(&self.conn_log));
            if let Some(handler) = current.engine.peer_inbound() {
                snap.engine.attach_peer_inbound(handler);
            }
            bind_script_runtime(
                &snap,
                &self.events,
                self.script_control_plane()
                    .map(|plane| plane as Weak<dyn crate::runtime::control_hooks::ControlHooks>),
            );
            snap.router
                .attach_metered_mode(Some(Arc::clone(&self.metered)));
            let dns = Arc::clone(&snap.dns);
            let fake_activation = match async {
                activation_plan
                    .verify(&current, &snap, &self.transparent.reload_config)
                    .context("verify snapshot activation plan")?;
                let activation = dns
                    .prepare_fake_ip_activation()
                    .await
                    .context("activate fake-IP state")?;
                activation_plan.verify(&current, &snap, &self.transparent.reload_config)?;
                snap.commit_remote_cache()
                    .context("publish remote resource caches")?;
                Ok::<_, anyhow::Error>(activation)
            }
            .await
            {
                Ok(activation) => activation,
                Err(error) => {
                    drop(_outbound_guard);
                    drop(_selection_guard);
                    let mut rollback = Vec::new();
                    if let Err(error) = self
                        .listeners
                        .lock()
                        .await
                        .reconcile_with_http_auth(
                            current_plan.data_addrs(),
                            *current_mtproto_listen,
                            current.port_forwarding.iter().cloned().collect(),
                            current_plan.http_listener_authentication(),
                        )
                        .await
                        .context("restore previous listeners")
                    {
                        rollback.push(error);
                    }
                    rollback.extend(
                        self.rollback_reload_network(&current, tproxy_applied, routes_applied)
                            .await,
                    );
                    return Err(reload_activation_failure(
                        error.context("prepare snapshot activation"),
                        rollback,
                    ));
                }
            };
            crate::runtime::observability::subscriber::set_runtime_log_size_limit(
                snap.general.log_file_size_limit_mb,
            );
            if self.profile_log_reload {
                match self.log_filter.reload(tracing_subscriber::EnvFilter::new(
                    snap.general.loglevel.env_filter(),
                )) {
                    Ok(()) => crate::runtime::observability::subscriber::set_runtime_log_verbose(
                        snap.general.loglevel == crate::runtime::general::LogLevel::Verbose,
                    ),
                    Err(error) => {
                        warn!(%error, "log filter reload failed; keeping the previous filter")
                    }
                }
            }
            self.transparent
                .reload_config
                .apply_hot_listeners(candidate_startup);
            if let Some(policy) = fallback_policy {
                self.events.publish(
                    "outbound.fallback",
                    serde_json::json!({ "revision": snap.revision, "policy": policy, "mode": "rule" }),
                );
            }
            fake_activation.commit();
            if let Err(error) = snap
                .router
                .inherit_temporary_rules(&current.router, &snap.profile)
            {
                warn!(%error, "discarding temporary rules incompatible with reloaded profile");
            }
            snap.engine.activate_adopted_sessions(&snap.dns);
            let previous = self.state.swap(snap);
            let active = self.state.load_full();
            activate_mtproto_runtime(&active);
            self.follow_network_metered_request(&active);
            self.group_tests.activate_revision(reload.revision);
            self.stores.store(Arc::clone(&candidate_stores));
            // No await separates activation from publishing its selected path.
            // A cancelled candidate build must never change active selection.
            *self
                .active_profile
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = profile_path;
            (previous, selection_warnings)
        };
        self.record_snapshot_provider_loads(&self.current());
        // Abort previous hijack listeners so :53 can re-bind.
        prev.hijack.abort();
        // Live client connections keep the replaced snapshot alive, so its
        // engine may drop long after activation. Release its pooled
        // transports now: exclusive owners such as a Tailscale identity must
        // be free for the new engine, and streams keep their own sessions.
        prev.engine.retire();
        log_selection_warning_entries(&selection_warnings);
        if matches!(reason, SnapshotActivationReason::Profile { .. }) {
            self.queue_script_event("profile-reloaded", serde_json::json!({}));
        }
        if matches!(reason, SnapshotActivationReason::Network) {
            info!(revision = reload.revision, "network context activated");
        } else if matches!(
            reason,
            SnapshotActivationReason::Profile {
                scheduled_provider_refresh: true
            }
        ) {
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
        Ok(activation_plan.reload)
    }

    pub(super) async fn rollback_reload_network(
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
            let profile = Arc::clone(&current.profile);
            let gateway = gateway.plan().clone();
            let result =
                run_blocking_manager(Arc::clone(tproxy), "Linux TPROXY manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("restore previous Linux TPROXY plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        if routes_applied && let Some(routes) = &self.transparent.routes {
            let profile = Arc::clone(&current.profile);
            let gateway = gateway.plan().clone();
            let result =
                run_blocking_manager(Arc::clone(routes), "TUN route manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("restore previous TUN route plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        errors
    }

    test_support_fn! {
        pub(super) async fn validate_profile_candidate_locked(
            &self,
            profile_path: &Path,
            installed_modules_dir: Option<&Path>,
        ) -> Result<()> {
            self.validate_profile_module_candidate_locked(profile_path, installed_modules_dir, None)
                .await
        }
    }

    pub(super) async fn validate_profile_module_candidate_locked(
        &self,
        profile_path: &Path,
        installed_modules_dir: Option<&Path>,
        module_source_overrides: Option<&crate::profile::ModuleSourceOverrides>,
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
            &stores,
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
                editor_source_directories: None,
                retain_profile_documents: false,
                refresh_geoip: false,
                cache_generation: None,
                provider_refresh_progress: None,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                reuse_script_store: None,
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir,
                module_source_overrides,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await?;
        reload_changes(&current, &candidate, &self.transparent.reload_config)?;
        Ok(())
    }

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
        let group = snap.engine.table().find_group(group)?;
        snap.engine.current_selection(&group.name).await
    }

    pub(crate) async fn policies_http_api(&self, include_external: bool) -> Value {
        let snap = self.state.load_full();
        crate::runtime::http_api::context::policies_http_api_value(&snap.engine, include_external)
            .await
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
            .table()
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

    pub(crate) async fn test_policies_http_api(&self, body: &Value) -> Result<Value> {
        let snap = self.current();
        Ok(
            crate::runtime::http_api::context::test_context_policies(&snap.engine, &snap.dns, body)
                .await,
        )
    }

    pub(crate) async fn test_policy_udp_http_api(&self, body: &Value) -> Result<Value> {
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_udp(policy, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => Ok(serde_json::json!({
                "ok": result.ok,
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "underlying": underlying,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_all_policies_udp_http_api(&self) -> Result<Value> {
        const MAX_CONCURRENT_UDP_TESTS: usize = 10;
        let snap = self.state.load_full();
        let names = snap
            .engine
            .table()
            .leaves
            .iter()
            .filter(|(_, leaf)| leaf.outbound.udp_capable())
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        let mut results = stream::iter(names)
            .map(|name| {
                let engine = Arc::clone(&snap.engine);
                let dns = Arc::clone(&snap.dns);
                async move {
                    match engine.test_policy_udp(&name, Some(dns)).await {
                        Ok((underlying, result)) => serde_json::json!({
                            "policy": name,
                            "underlying": underlying,
                            "ok": result.ok,
                            "supported": true,
                            "latency_ms": result.latency_ms,
                            "error": result.error,
                        }),
                        Err(error) => serde_json::json!({
                            "policy": name,
                            "ok": false,
                            "supported": !crate::runtime::group::is_unsupported_policy_test(&error),
                            "error": format!("{error:#}"),
                            "error_code": crate::runtime::user_error::status_error_code(&error),
                        }),
                    }
                }
            })
            .buffer_unordered(MAX_CONCURRENT_UDP_TESTS)
            .collect::<Vec<_>>()
            .await;
        results.sort_by(|left, right| left["policy"].as_str().cmp(&right["policy"].as_str()));
        Ok(serde_json::json!({
            "ok": results.iter().all(|result| result["ok"] == true),
            "revision": snap.revision,
            "results": results,
        }))
    }

    pub(crate) async fn test_policy_nat_type_http_api(&self, body: &Value) -> Result<Value> {
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let (server, host, port) = match parse_stun_server(body) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(control_error_value(format!("{error:#}"))),
        };
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_nat_type(policy, &host, port, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => {
                let nat_type = match (result.mapping_behavior, result.filtering_behavior) {
                    (Some(mapping), Some(filtering)) => {
                        format!("{mapping} mapping, {filtering} filtering")
                    }
                    _ => "unknown".into(),
                };
                Ok(serde_json::json!({
                    "ok": result.mapped_address.is_some(),
                    "supported": true,
                    "revision": snap.revision,
                    "policy": policy,
                    "underlying": underlying,
                    "server": server,
                    "mapped_address": result.mapped_address,
                    "nat_type": nat_type,
                    "mapping_behavior": result.mapping_behavior,
                    "filtering_behavior": result.filtering_behavior,
                    "rfc5780_supported": result.rfc5780_supported,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                }))
            }
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_nat_type_http_api(&self, body: &Value) -> Result<Value> {
        let (server, host, port) = match parse_stun_server(body) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(control_error_value(format!("{error:#}"))),
        };
        let snap = self.state.load_full();
        let mut meta = crate::runtime::router::RequestMeta {
            host: host.clone(),
            port,
            protocol: Some("STUN".into()),
            ..Default::default()
        };
        let detail = snap
            .router
            .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
            .await;
        let matched_rule = if let Some(id) = detail.temporary_rule_id {
            format!("{}#{id}", detail.rule_type)
        } else {
            detail.rule_index.map_or_else(
                || "DEFAULT".into(),
                |index| format!("{}#{index}", detail.rule_type),
            )
        };
        let policy = detail.policy;
        match snap
            .engine
            .test_policy_nat_type(&policy, &host, port, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => {
                let nat_type = match (result.mapping_behavior, result.filtering_behavior) {
                    (Some(mapping), Some(filtering)) => {
                        format!("{mapping} mapping, {filtering} filtering")
                    }
                    _ => "unknown".into(),
                };
                Ok(serde_json::json!({
                    "ok": result.mapped_address.is_some(),
                    "supported": true,
                    "revision": snap.revision,
                    "policy": policy,
                    "matched_rule": matched_rule,
                    "underlying": underlying,
                    "server": server,
                    "mapped_address": result.mapped_address,
                    "nat_type": nat_type,
                    "mapping_behavior": result.mapping_behavior,
                    "filtering_behavior": result.filtering_behavior,
                    "rfc5780_supported": result.rfc5780_supported,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                }))
            }
            Err(error) => Ok(policy_test_error_value(snap.revision, &policy, &error)),
        }
    }

    pub(crate) async fn test_policy_external_ip_http_api(&self, body: &Value) -> Result<Value> {
        const DEFAULT_URL: &str = "https://api64.ipify.org";
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_URL);
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_external_ip(policy, url, Arc::clone(&snap.dns))
            .await
        {
            Ok(result) => Ok(serde_json::json!({
                "ok": result.ip.is_some(),
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "target": url,
                "ip": result.ip,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_external_ip_http_api(&self, body: &Value) -> Result<Value> {
        const DEFAULT_URL: &str = "https://api64.ipify.org";
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_URL);
        if url.len() > 4096 {
            return Ok(control_error_value("target URL is too long"));
        }
        if let Err(error) = crate::runtime::group::validate_probe_url(url) {
            return Ok(control_error_value(format!("{error:#}")));
        }
        let parsed = reqwest::Url::parse(url)?;
        let host = parsed.host_str().context("target URL has no host")?;
        let port = parsed
            .port_or_known_default()
            .context("target URL has no port")?;
        let snap = self.state.load_full();
        let mut meta = crate::runtime::router::RequestMeta {
            host: host.to_string(),
            port,
            protocol: Some(
                if parsed.scheme() == "https" {
                    "HTTPS"
                } else {
                    "HTTP"
                }
                .into(),
            ),
            url: Some(url.to_string()),
            user_agent: Some(crate::runtime::group::HTTP_PROBE_USER_AGENT.into()),
            ..Default::default()
        };
        let detail = snap
            .router
            .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
            .await;
        let matched_rule = if let Some(id) = detail.temporary_rule_id {
            format!("{}#{id}", detail.rule_type)
        } else {
            detail.rule_index.map_or_else(
                || "DEFAULT".into(),
                |index| format!("{}#{index}", detail.rule_type),
            )
        };
        let policy = detail.policy;
        match snap
            .engine
            .test_policy_external_ip(&policy, url, Arc::clone(&snap.dns))
            .await
        {
            Ok(result) => Ok(serde_json::json!({
                "ok": result.ip.is_some(),
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "matched_rule": matched_rule,
                "target": url,
                "ip": result.ip,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, &policy, &error)),
        }
    }

    pub(crate) async fn test_all_policies_http_api(&self, body: &Value) -> Result<Value> {
        let snap = self.state.load_full();
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(&snap.engine.table().proxy_test_url);
        match snap
            .engine
            .test_all_policies(url, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok(results) => Ok(serde_json::json!({
                "ok": results.iter().all(|result| result.ok),
                "revision": snap.revision,
                "results": results.into_iter().map(|result| serde_json::json!({
                    "policy": result.member,
                    "ok": result.ok,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                })).collect::<Vec<_>>(),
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

    pub(crate) fn surge_geoip_lookup(&self, ip: &str) -> Result<Value> {
        let snap = self.state.load();
        crate::runtime::http_api::context::surge_geoip_lookup(&snap.geoip, ip)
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
        crate::runtime::http_api::context::dns_cache_value(&snapshot.dns).await
    }

    /// Milliseconds a probe query takes through the active resolver.
    pub async fn dns_delay_ms(&self) -> Result<u64, String> {
        self.current().dns.measure_delay().await
    }

    pub(crate) async fn surge_dns_delay(&self) -> Value {
        match self.dns_delay_ms().await {
            Ok(delay) => serde_json::json!({ "delay": delay }),
            Err(error) => control_error_value(error),
        }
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

    fn dns_upstream_test_response(
        revision: u64,
        probes: Vec<crate::runtime::dns::DnsUpstreamProbe>,
    ) -> Value {
        let mut delay = std::collections::BTreeMap::new();
        let mut errors = std::collections::BTreeMap::new();
        for probe in probes {
            if let Some(value) = probe.delay_us {
                delay.insert(probe.server, value);
            } else if let Some(error) = probe.error {
                errors.insert(probe.server, error);
            }
        }
        let ok = !delay.is_empty() && errors.is_empty();
        serde_json::json!({
            "ok": ok,
            "revision": revision,
            "delay": delay,
            "errors": errors,
        })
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

    pub(super) fn resolve_named_profile(&self, name: &str) -> Result<PathBuf> {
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

    pub(crate) async fn check_named_profile(&self, name: &str) -> Result<()> {
        self.check_named_profile_source(name, true).await
    }

    async fn check_named_profile_source(&self, name: &str, check_rulesets: bool) -> Result<()> {
        let path = self.resolve_named_profile(name)?;
        tokio::task::spawn_blocking(move || {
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
                    check_rulesets,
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
        })
        .await
        .context("profile check blocking task failed")?
    }

    pub(crate) async fn export_current_profile(&self, sensitive: bool) -> Result<String> {
        if sensitive {
            bail!("exporting unredacted profile text is not allowed");
        }
        let path = self.active_profile_path();
        tokio::task::spawn_blocking(move || {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            Ok(crate::runtime::effective_config::redact_profile_text(&text))
        })
        .await
        .context("profile export blocking task failed")?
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

    pub(crate) async fn surge_profile_list(&self) -> Value {
        serde_json::json!({ "profiles": self.list_profile_names().await })
    }

    pub(crate) async fn surge_profile_check(&self, body: &Value) -> Value {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return control_error_value("name is required");
        };
        match self.check_named_profile(name).await {
            Ok(()) => serde_json::json!({ "error": serde_json::Value::Null }),
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(crate) async fn surge_current_profile(
        &self,
        query: &BTreeMap<String, String>,
    ) -> Result<Value> {
        let sensitive = query
            .get("sensitive")
            .map(|value| value != "0" && value != "false")
            .unwrap_or(false);
        match self.export_current_profile(sensitive).await {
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

    pub(crate) async fn surge_modules_update(self: &Arc<Self>, body: &Value) -> Result<Value> {
        let _guard = self.module_updates.lock_gate().await;
        match self.update_modules(body, None).await {
            Ok(value) => Ok(value),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn sleep_connection_cutoff(&self) -> u64 {
        self.conn_log.sleep_connection_cutoff()
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) async fn cancel_before_system_wake(&self, cutoff: u64) -> usize {
        self.conn_log.cancel_before_system_wake(cutoff).await
    }

    pub(crate) async fn reconcile_live_listeners(
        &self,
        addrs: Vec<(std::net::SocketAddr, &'static str)>,
        mtproto_listen: Option<std::net::SocketAddr>,
        port_forwarding: Vec<crate::profile::PortForwardingConfig>,
        http_auth: Vec<(std::net::SocketAddr, crate::runtime::ProxyAuth)>,
    ) -> Result<()> {
        let mut live = self.listeners.lock().await;
        live.reconcile_with_http_auth(addrs, mtproto_listen, port_forwarding, http_auth)
            .await
    }

    pub(crate) async fn stop_accepting_live_listeners(&self) {
        let mut live = self.listeners.lock().await;
        live.stop_accepting().await;
    }

    pub(super) fn is_control_source_banned(&self, address: std::net::IpAddr) -> bool {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_banned(address, Instant::now())
    }

    pub(super) fn record_control_auth_failure(&self, address: std::net::IpAddr) -> bool {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_failure(address, Instant::now())
    }

    pub(super) fn clear_control_source_ban(&self, address: std::net::IpAddr) {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_source(address);
    }

    pub(super) fn active_security_bans(&self) -> Vec<super::security_ban::ActiveBan> {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active(Instant::now())
    }

    pub(super) fn clear_all_security_bans(&self) -> usize {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_all()
    }

    pub(super) fn event_namespace(&self) -> &str {
        self.events.namespace()
    }

    pub(super) fn events_snapshot_filtered(
        &self,
        after: u64,
        namespace: Option<&str>,
        limit: usize,
        kind: Option<&str>,
        category: Option<&str>,
        severity: Option<&str>,
    ) -> crate::runtime::ControlEvents {
        let (after, _) = self.events.resolve_cursor(after, namespace);
        self.events
            .snapshot_filtered(after, limit, kind, category, severity)
    }

    pub(super) fn event_logs(
        &self,
        after: u64,
        namespace: Option<&str>,
        limit: usize,
    ) -> crate::runtime::ControlLogs {
        let (after, _) = self.events.resolve_cursor(after, namespace);
        self.events.logs(after, limit)
    }

    pub(super) fn open_event_stream(
        &self,
        after: u64,
        namespace: Option<&str>,
        kind: Option<&str>,
    ) -> (
        tokio::sync::broadcast::Receiver<Arc<crate::runtime::ControlEvent>>,
        u64,
        bool,
        crate::runtime::ControlEvents,
        String,
    ) {
        let receiver = self.events.subscribe();
        let (after, reset) = self.events.resolve_cursor(after, namespace);
        let snapshot = self
            .events
            .stream_snapshot(after, MAX_CONTROL_EVENT_LIMIT, kind);
        (
            receiver,
            after,
            reset,
            snapshot,
            self.events.namespace().to_owned(),
        )
    }

    pub(super) fn module_catalog(&self) -> Result<crate::runtime::modules::ModuleCatalog> {
        crate::runtime::modules::ModuleCatalog::open(&self.directories.state_dir)
    }

    pub(super) fn listed_profile_modules(&self) -> Result<Vec<String>> {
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

    pub fn list_modules(&self) -> Result<Value> {
        self.list_modules_with_import_candidate(None)
    }

    /// One module's inventory entry plus its source text. `source` selects
    /// `installed` or `local` when both kinds share the name.
    pub fn module_detail(&self, name: &str, source: Option<&str>) -> Result<Value> {
        let listing = self.list_modules()?;
        let entry = listing["modules"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|module| {
                module["name"] == name && source.is_none_or(|source| module["source"] == source)
            })
            .cloned()
            .with_context(|| format!("module `{name}` was not found"))?;
        let path = match entry["source"].as_str() {
            Some("installed") => entry["file"]
                .as_str()
                .map(|file| {
                    self.module_catalog()
                        .map(|catalog| catalog.root().join(file))
                })
                .transpose()?,
            _ => entry["source_path"].as_str().map(PathBuf::from),
        }
        .context("module source is unavailable")?;
        let text = crate::runtime::modules::read_module_text(
            &path,
            crate::runtime::modules::MAX_MODULE_BYTES,
        )
        .ok();
        let mut entry = entry;
        entry["text"] = text.into();
        Ok(serde_json::json!({ "ok": true, "module": entry }))
    }

    pub(super) fn list_modules_with_import_candidate(
        &self,
        import_candidate: Option<&Path>,
    ) -> Result<Value> {
        let catalog = self.module_catalog()?;
        let installed = catalog.list()?;
        let profile_names = self.listed_profile_modules().unwrap_or_default();
        let profile_path = self.active_profile_path();
        let declarations = crate::profile::parse_file(
            &profile_path,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .and_then(|profile| {
            crate::profile::resolve_profile_module_sources_with_arguments(
                &profile,
                &profile_path,
                &Default::default(),
                Some(catalog.root()),
            )
        });
        let declarations_inspected = declarations.is_ok();
        let declarations = declarations.unwrap_or_default();
        let declared_sources = declarations
            .iter()
            .map(|declaration| declaration.source.clone())
            .collect::<Vec<_>>();
        let declared_arguments = |name: Option<&str>, path: &Path| {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            declarations
                .iter()
                .find(|declaration| {
                    name.is_none_or(|name| declaration.source.name == name)
                        && declaration
                            .source
                            .path
                            .canonicalize()
                            .unwrap_or_else(|_| declaration.source.path.clone())
                            == canonical
                })
                .map(|declaration| declaration.arguments.clone())
                .unwrap_or_default()
        };
        let mut local = crate::runtime::modules::local_module_inventory(
            &profile_path,
            &catalog,
            &declared_sources,
            import_candidate,
        )?;
        for module in &mut local {
            let Some(path) = module["source_path"].as_str().map(PathBuf::from) else {
                continue;
            };
            let mut arguments =
                serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                    module["arguments"].clone(),
                )
                .unwrap_or_default();
            arguments.extend(declared_arguments(None, &path));
            if let Some(object) = module.as_object_mut() {
                object.extend(crate::runtime::modules::module_details(&path, &arguments));
            }
        }
        let profile_declared = profile_names
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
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
        let mut modules = installed
            .into_iter()
            .map(|module| -> Result<Value> {
                let info = catalog.source_info_for(&module)?;
                let path = catalog.root().join(&module.file);
                let declared_installed = declarations.iter().any(|declaration| {
                    declaration.source.name == module.name && declaration.source.path == path
                });
                let mut arguments = module.arguments.clone();
                arguments.extend(declared_arguments(Some(&module.name), &path));
                let shadowed = profile_declared.contains(&module.name) && !declared_installed;
                let mut entry = serde_json::json!({
                    "name": module.name,
                    "file": module.file,
                    "url": module.url,
                    "enabled": module.enabled,
                    "source": "installed",
                    "type": "remote",
                    "profile_declared": declared_installed,
                    "shadowed": shadowed,
                    "effective_enabled": !shadowed && (module.enabled || declared_installed),
                    "display_name": info.name,
                    "description": info.description,
                    "arguments_description": info.arguments_description,
                    "system": info.system,
                    "requirement": info.requirement,
                    "argument_defaults": info.arguments,
                    "argument_names": info.argument_names,
                    "headers": info.headers,
                    "arguments": module.arguments,
                });
                if let Some(object) = entry.as_object_mut() {
                    object.extend(crate::runtime::modules::module_details(&path, &arguments));
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>>>()?;
        for module in &local {
            if let Some(name) = module["name"].as_str() {
                if !available.iter().any(|value| value == name) {
                    available.push(name.to_owned());
                }
                if module["effective_enabled"] == true && !enabled.iter().any(|value| value == name)
                {
                    enabled.push(name.to_owned());
                }
            }
        }
        available.sort();
        enabled.sort();
        modules.extend(local);
        Ok(serde_json::json!({
            "ok": true,
            "enabled": enabled,
            "available": available,
            "modules": modules,
            "declarations_inspected": declarations_inspected,
            "profile_path": profile_path,
        }))
    }

    pub(super) async fn update_modules(
        self: &Arc<Self>,
        body: &Value,
        expected_profile: Option<&Path>,
    ) -> Result<Value> {
        if body.get("content").is_some() {
            return self.update_module_source(body, expected_profile).await;
        }
        if body.get("source").and_then(Value::as_str) == Some("local") {
            let profile_path = body
                .get("profile_path")
                .map(|value| {
                    value
                        .as_str()
                        .context("local module profile_path must be text")
                })
                .transpose()?
                .map(PathBuf::from);
            let file = body
                .get("file")
                .and_then(Value::as_str)
                .context("file is required for a local module")?
                .to_owned();
            let enabled = body
                .get("enabled")
                .map(|value| {
                    value
                        .as_bool()
                        .context("local module enabled must be a boolean")
                })
                .transpose()?;
            let arguments = body
                .get("arguments")
                .map(|value| {
                    serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                        value.clone(),
                    )
                })
                .transpose()
                .context("local module arguments must be a string map")?;
            ensure!(
                enabled.is_some() || arguments.is_some(),
                "local module update requires enabled or arguments"
            );
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    if let Some(profile_path) = profile_path {
                        ensure!(
                            self.active_profile_path() == profile_path,
                            "active profile changed before local module update"
                        );
                    }
                    let path = crate::runtime::modules::resolve_local_module_file(
                        &self.active_profile_path(),
                        &file,
                    )?;
                    ensure!(
                        !path.starts_with(
                            self.directories.state_dir.join("modules").canonicalize()?
                        ),
                        "installed module sources cannot be configured as local modules"
                    );
                    if enabled != Some(false) || arguments.is_some() {
                        let text = crate::runtime::modules::read_module_text(&path, 1024 * 1024)?;
                        crate::profile::inspect_module_source(&text)?;
                    }
                    catalog.set_local_instance(&path, enabled, arguments)
                })
                .await;
        }
        if let Some(name) = body.get("uninstall").and_then(Value::as_str) {
            let name = name.to_owned();
            return self
                .commit_module_update(expected_profile, move |catalog| catalog.uninstall(&name))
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
                .commit_module_update(expected_profile, move |catalog| {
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
            let name = name.to_owned();
            let url = url.to_owned();
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let arguments = body
                .get("arguments")
                .map(|value| {
                    serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                        value.clone(),
                    )
                })
                .transpose()
                .context("module arguments must be a string map")?;
            if let Some(arguments) = &arguments {
                crate::profile::validate_module_argument_overrides(arguments)
                    .map_err(|error| anyhow::anyhow!(error))?;
            }
            let text = self.fetch_module_text(&url).await?;
            let started = unix_time_millis() / 1000;
            let mut installed = None;
            let result = self
                .commit_module_update(expected_profile, |catalog| {
                    installed = Some(catalog.install(&name, &url, text.as_bytes())?.name);
                    if let Some(arguments) = arguments {
                        catalog.set_arguments(&name, arguments)?;
                    }
                    catalog.set_enabled(&name, enabled)?;
                    Ok(())
                })
                .await?;
            if result.get("error").is_none()
                && let Some(installed) = installed
            {
                self.refresh_module_resources(&installed, started);
            }
            return Ok(result);
        }
        if let Some(arguments) = body.get("arguments") {
            let name = body
                .get("name")
                .and_then(Value::as_str)
                .context("name is required to set module arguments")?
                .to_owned();
            let arguments = serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                arguments.clone(),
            )
            .context("module arguments must be a string map")?;
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    catalog.set_arguments(&name, arguments)?;
                    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
                        catalog.set_enabled(&name, enabled)?;
                    }
                    Ok(())
                })
                .await;
        }
        if let Some(name) = body.get("name").and_then(Value::as_str)
            && let Some(enabled) = body.get("enabled").and_then(Value::as_bool)
        {
            let name = name.to_owned();
            return self
                .commit_module_update(expected_profile, move |catalog| {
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
        self.commit_module_update(expected_profile, move |catalog| {
            for (name, enabled) in toggles {
                catalog.set_enabled(&name, enabled)?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn commit_module_update<F>(
        &self,
        expected_profile: Option<&Path>,
        mutate: F,
    ) -> Result<Value>
    where
        F: FnOnce(&crate::runtime::modules::ModuleCatalog) -> Result<()>,
    {
        let _reload_guard = self.reload_lock.lock().await;
        if let Some(expected) = expected_profile {
            ensure!(
                self.active_profile_path() == expected,
                "active profile changed during module update"
            );
        }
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

    pub(super) async fn fetch_module_text(&self, url: &str) -> Result<String> {
        // Loopback installs are a control-plane action and must not depend on
        // the current group selection. Public HTTPS still follows runtime policy.
        let fetch_policy = if url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]")
        {
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::bootstrap(
                self.current().engine.runtime_metrics(),
            )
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
                crate::runtime::provider::remote_cache::display_remote_resource(url)
            )
        })?;
        Ok(text)
    }

    pub fn network_summary(&self) -> crate::runtime::ControlNetworkSummary {
        let mut network = crate::runtime::network::diagnostic_snapshot();
        let snap = self.current();
        if let Some(context) = &snap.network_context {
            network.ssid = context.ssid.clone();
            network.routers = context.routers.clone();
            network.network_type = context.network_type.map(|kind| match kind {
                crate::profile::SubnetNetworkType::Wifi => "wifi".into(),
                crate::profile::SubnetNetworkType::Wired => "wired".into(),
                crate::profile::SubnetNetworkType::Cellular => "cellular".into(),
            });
        }
        let dns_servers = snap
            .dns
            .config()
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let mut warnings = Vec::new();
        if network.interfaces.is_empty() {
            warnings.push("no active default-route interface was detected".into());
        }
        if network.addresses.is_empty() && !network.interfaces.is_empty() {
            warnings.push("the default-route interface has no IP address".into());
        }
        if network.routers.is_empty() {
            warnings.push("no default router was detected".into());
        }
        if dns_servers.is_empty() {
            warnings.push("the active profile has no explicit DNS server".into());
        }
        #[cfg(windows)]
        let wifi_access = crate::runtime::network::windows::wifi_access().map(|access| {
            use crate::runtime::network::windows::WifiAccess;
            match access {
                WifiAccess::Allowed => "allowed".to_owned(),
                WifiAccess::Denied => {
                    warnings.push(
                        "Windows location access is off for Spike, so SSID and BSSID are unavailable to subnet rules"
                            .into(),
                    );
                    "denied".to_owned()
                }
            }
        });
        #[cfg(not(windows))]
        let wifi_access = None;
        crate::runtime::ControlNetworkSummary {
            schema_version: 1,
            ok: true,
            addresses: network.addresses,
            interfaces: network.interfaces,
            routers: network.routers.iter().map(ToString::to_string).collect(),
            network_type: network.network_type,
            ssid: network.ssid,
            wifi_access,
            dns_servers,
            warnings,
        }
    }

    pub async fn profile_diff(&self) -> Result<Value> {
        let path = self.active_profile_path();
        let directories = self.directories.clone();
        let (changes, diff) = tokio::task::spawn_blocking(move || {
            let options = crate::profile::ParseOptions {
                expand_includes: false,
                base_dir: path.parent().map(Path::to_path_buf),
                ..Default::default()
            };
            let base = crate::profile::parse_file(&path, &options)
                .with_context(|| format!("parse {}", path.display()))?;
            let mut effective_options = options;
            effective_options.expand_includes = true;
            let module_dir = directories.state_dir.join("modules");
            let loaded = crate::runtime::load_profile_with_modules(
                &path,
                &effective_options,
                &directories.cache_dir,
                Some(&module_dir),
            );
            let effective = futures_executor_block(loaded)?;
            anyhow::Ok(profile_comparison(&base, &effective))
        })
        .await
        .context("compare effective profile")??;
        Ok(serde_json::json!({
            "ok": true,
            "changed": !diff.is_empty(),
            "changes": changes,
            "diff": diff,
        }))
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

fn profile_comparison(
    before: &crate::profile::Profile,
    after: &crate::profile::Profile,
) -> (Vec<Value>, String) {
    // Both sides go through the export redaction: unchanged context lines
    // and module-added lines can carry credentials too.
    let redact = |profile| {
        crate::runtime::effective_config::redact_profile_text(&profile_lines(profile).join("\n"))
    };
    let before = redact(before);
    let after = redact(after);
    if before == after {
        return (Vec::new(), String::new());
    }
    let before = format!("{before}\n");
    let after = format!("{after}\n");
    let comparison = similar::TextDiff::from_lines(&before, &after);
    let changes = comparison
        .iter_all_changes()
        .filter_map(|change| {
            let op = match change.tag() {
                similar::ChangeTag::Delete => "remove",
                similar::ChangeTag::Insert => "add",
                similar::ChangeTag::Equal => return None,
            };
            Some(serde_json::json!({
                "op": op,
                "text": change.to_string().trim_end_matches('\n'),
            }))
        })
        .take(200)
        .collect();
    let diff = comparison
        .unified_diff()
        .header("original", "effective")
        .to_string();
    (changes, diff)
}

fn connections_view(
    snapshot: crate::runtime::stats::ConnectionSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    recent_after: Option<&str>,
) -> crate::runtime::ControlConnections {
    use crate::runtime::http_capture::connection_filter_allows;

    let recent_cursor = snapshot.recent_cursor();
    let newer = recent_after.and_then(|cursor| snapshot.recent_newer_than(cursor));
    let mut live = snapshot.live;
    live.retain(|connection| connection_filter_allows(filter, connection));
    let visible = snapshot
        .recent
        .into_iter()
        .enumerate()
        .filter(|(_, connection)| connection_filter_allows(filter, connection));
    let (recent, recent_ids) = match newer {
        Some(newer) => {
            let mut ids = Vec::new();
            let mut recent = Vec::new();
            for (index, connection) in visible {
                ids.push(connection.id);
                if index < newer {
                    recent.push(Arc::unwrap_or_clone(connection));
                }
            }
            (recent, Some(ids))
        }
        None => (
            visible
                .map(|(_, connection)| Arc::unwrap_or_clone(connection))
                .collect(),
            None,
        ),
    };
    crate::runtime::ControlConnections {
        schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
        ok: true,
        sequence: snapshot.sequence,
        live,
        recent,
        recent_cursor: Some(recent_cursor),
        recent_ids,
    }
}

/// Identifies the memory filter inside change cursors, so widening or
/// narrowing it makes older cursors fall back to full lists.
fn memory_filter_fingerprint(filter: &crate::runtime::ControlHttpCaptureFilter) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(filter)
        .unwrap_or_default()
        .hash(&mut hasher);
    hasher.finish()
}

async fn connections_changes(
    log: &crate::runtime::stats::ConnectionLog,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    since: Option<&str>,
) -> crate::runtime::ControlConnectionsChanges {
    let fingerprint = memory_filter_fingerprint(filter);
    let since = since
        .and_then(crate::runtime::stats::ConnectionChangesCursor::parse)
        .filter(|cursor| cursor.filter == fingerprint);
    let snapshot = log.snapshot_changes(since).await;
    connections_changes_view(snapshot, filter, fingerprint)
}

fn connections_changes_view(
    snapshot: crate::runtime::stats::ConnectionChangesSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    fingerprint: u64,
) -> crate::runtime::ControlConnectionsChanges {
    use crate::runtime::http_capture::connection_filter_allows;

    let since = snapshot.since.map(|cursor| cursor.sequence);
    let mut removed_live_ids = snapshot.removed_live_ids;
    let mut live = Vec::new();
    let mut live_stats = Vec::new();
    for connection in snapshot.live {
        if !connection_filter_allows(filter, &connection.view) {
            // Only a connection changed since the cursor can have been sent
            // before; one that was never visible is not worth a removal.
            if since.is_some_and(|since| connection.revision > since) {
                removed_live_ids.push(connection.view.id);
            }
            continue;
        }
        live_stats.push(crate::runtime::ControlConnectionLiveStat {
            id: connection.view.id,
            upload_bytes: connection.upload_bytes,
            download_bytes: connection.download_bytes,
            duration_ms: u64::try_from(connection.duration_ms).unwrap_or(u64::MAX),
            modified: connection.modified,
        });
        if since.is_none_or(|since| connection.revision > since) {
            live.push(connection.materialize());
        }
    }
    live.sort_unstable_by_key(|connection| connection.id);
    live_stats.sort_unstable_by_key(|stat| stat.id);
    removed_live_ids.sort_unstable();
    removed_live_ids.dedup();
    let mut recent = Vec::new();
    let mut recent_ids = Vec::new();
    for (index, connection) in snapshot.recent.into_iter().enumerate() {
        if !connection_filter_allows(filter, &connection) {
            continue;
        }
        recent_ids.push(connection.id);
        if index < snapshot.recent_newer {
            recent.push(Arc::unwrap_or_clone(connection));
        }
    }
    let cursor = crate::runtime::stats::ConnectionChangesCursor {
        epoch: snapshot.epoch,
        sequence: snapshot.sequence,
        finished: snapshot.finished,
        filter: fingerprint,
    };
    crate::runtime::ControlConnectionsChanges {
        schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
        ok: true,
        cursor: cursor.encode(),
        revision: snapshot.sequence,
        reset: since.is_none(),
        live,
        removed_live_ids,
        live_stats,
        recent,
        recent_ids,
    }
}

fn processes_view(
    snapshot: &crate::runtime::stats::ConnectionSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
) -> crate::runtime::ControlProcesses {
    use crate::runtime::http_capture::connection_filter_allows;

    let mut processes = BTreeMap::<String, crate::runtime::ControlProcess>::new();
    let live = snapshot.live.iter().map(|connection| (connection, true));
    let recent = snapshot
        .recent
        .iter()
        .map(|connection| (connection.as_ref(), false));
    for (connection, active) in live.chain(recent) {
        if !connection_filter_allows(filter, connection) {
            continue;
        }
        let metadata = connection.process.as_ref();
        let name = metadata
            .and_then(|process| process.name.as_deref().or(process.path.as_deref()))
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("Unknown");
        let entry =
            processes
                .entry(name.to_string())
                .or_insert_with(|| crate::runtime::ControlProcess {
                    name: name.to_string(),
                    path: None,
                    pids: Vec::new(),
                    active_connections: 0,
                    total_connections: 0,
                    upload_bytes: 0,
                    download_bytes: 0,
                    last_started_unix_ms: 0,
                });
        if let Some(metadata) = metadata {
            if entry.path.is_none() {
                entry.path.clone_from(&metadata.path);
            }
            if let Some(pid) = metadata.pid
                && let Err(index) = entry.pids.binary_search(&pid)
            {
                entry.pids.insert(index, pid);
            }
        }
        entry.active_connections += u64::from(active);
        entry.total_connections += 1;
        entry.upload_bytes = entry.upload_bytes.saturating_add(connection.upload_bytes);
        entry.download_bytes = entry
            .download_bytes
            .saturating_add(connection.download_bytes);
        entry.last_started_unix_ms = entry.last_started_unix_ms.max(connection.started_unix_ms);
    }
    let mut processes = processes.into_values().collect::<Vec<_>>();
    processes.sort_by(|left, right| {
        right
            .active_connections
            .cmp(&left.active_connections)
            .then_with(|| {
                right
                    .upload_bytes
                    .saturating_add(right.download_bytes)
                    .cmp(&left.upload_bytes.saturating_add(left.download_bytes))
            })
            .then_with(|| left.name.cmp(&right.name))
    });
    crate::runtime::ControlProcesses {
        schema_version: crate::runtime::CONTROL_PROCESSES_SCHEMA_VERSION,
        ok: true,
        sequence: snapshot.sequence,
        processes,
    }
}

impl crate::runtime::control_hooks::ControlHooks for ControlPlane {
    fn post_rule_notification(&self, body: &str, rule: &str) {
        let data = serde_json::json!({
            "title": "Rule matched",
            "subtitle": "",
            "body": body,
            "identifier": format!("spike-rule-{:032x}", rand::random::<u128>()),
            "rule": Self::display_control_rule(rule),
        });
        self.events.publish("rule.notification", &data);
        self.queue_script_event("notification", data);
    }

    #[cfg(feature = "scripting")]
    fn post_script_notification(&self, data: Value) {
        self.events.publish("script.notification", &data);
        self.queue_script_event("notification", data);
    }

    #[cfg(feature = "scripting")]
    fn call_http_api(
        self: Arc<Self>,
        method: String,
        path: String,
        body: Value,
    ) -> crate::runtime::control_hooks::HttpApiFuture {
        Box::pin(async move { self.call_surge_http_api(&method, &path, body).await })
    }
}

/// A failed policy test. A test that does not apply to the policy (for example
/// the NAT type test through Tailscale without an exit node) is reported as a
/// completed result with `supported: false`; other failures stay request errors.
fn policy_test_error_value(revision: u64, policy: &str, error: &anyhow::Error) -> Value {
    let mut value = crate::runtime::http_api::anyhow_error_value(error);
    if crate::runtime::group::is_unsupported_policy_test(error) {
        value["supported"] = false.into();
        value["revision"] = revision.into();
        value["policy"] = policy.into();
    }
    value
}

#[cfg(test)]
mod connections_changes_tests {
    use super::*;
    use crate::runtime::stats::ConnectionLog;
    use crate::runtime::{ControlConnection, ControlConnectionsChanges, ControlHttpCaptureFilter};
    use std::collections::BTreeMap;

    /// What a front end holds after applying change responses.
    #[derive(Default)]
    struct Mirror {
        live: BTreeMap<u64, ControlConnection>,
        stats: BTreeMap<u64, (u64, u64)>,
        recent: Vec<ControlConnection>,
        cursor: Option<String>,
        resets: usize,
    }

    impl Mirror {
        async fn sync(&mut self, log: &ConnectionLog, filter: &ControlHttpCaptureFilter) {
            let changes = connections_changes(log, filter, self.cursor.as_deref()).await;
            self.apply(changes);
        }

        fn apply(&mut self, changes: ControlConnectionsChanges) {
            if changes.reset {
                self.resets += 1;
                self.live.clear();
                self.recent.clear();
            }
            for id in &changes.removed_live_ids {
                self.live.remove(id);
            }
            for connection in changes.live {
                self.live.insert(connection.id, connection);
            }
            self.stats = changes
                .live_stats
                .iter()
                .map(|stat| (stat.id, (stat.upload_bytes, stat.download_bytes)))
                .collect();
            self.live.retain(|id, _| self.stats.contains_key(id));
            let mut held: BTreeMap<u64, ControlConnection> = self
                .recent
                .drain(..)
                .chain(changes.recent)
                .map(|connection| (connection.id, connection))
                .collect();
            self.recent = changes
                .recent_ids
                .iter()
                .map(|id| held.remove(id).expect("recent id without a record"))
                .collect();
            self.cursor = Some(changes.cursor);
        }
    }

    /// Starts a connection that stays live until `log.finish` is called; the
    /// tracking handle is leaked because dropping it would finish the entry.
    async fn start(log: &Arc<ConnectionLog>, host: &str, kind: &str) -> u64 {
        let tracked = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                kind,
            )
            .await;
        let id = tracked.id();
        std::mem::forget(tracked);
        id
    }

    fn ids(connections: &[ControlConnection]) -> Vec<u64> {
        connections.iter().map(|connection| connection.id).collect()
    }

    async fn full(log: &ConnectionLog, filter: &ControlHttpCaptureFilter) -> (Vec<u64>, Vec<u64>) {
        let view = connections_view(log.snapshot_shared().await, filter, None);
        (ids(&view.live), ids(&view.recent))
    }

    #[tokio::test]
    async fn first_request_is_a_reset_with_complete_lists() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let live = start(&log, "a.test", "connect").await;
        let done = start(&log, "b.test", "connect").await;
        log.finish(done, true, None).await;

        let changes = connections_changes(&log, &filter, None).await;
        assert!(changes.reset);
        assert_eq!(ids(&changes.live), vec![live]);
        assert_eq!(ids(&changes.recent), vec![done]);
        assert_eq!(changes.recent_ids, vec![done]);
        assert!(changes.removed_live_ids.is_empty());
        assert_eq!(changes.live_stats.len(), 1);
        let legacy = connections_view(log.snapshot_shared().await, &filter, None);
        assert_eq!(changes.revision, legacy.sequence);
    }

    #[tokio::test]
    async fn unchanged_log_returns_an_empty_delta_with_fresh_counters() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let tracked = log
            .start(
                "127.0.0.1:1000".into(),
                "a.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let first = connections_changes(&log, &filter, None).await;
        tracked.activity_marker().add_download_bytes(512);

        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert!(delta.live.is_empty() && delta.recent.is_empty());
        assert!(delta.removed_live_ids.is_empty());
        assert_eq!(delta.cursor, first.cursor);
        assert_eq!(delta.live_stats[0].download_bytes, 512);
    }

    #[tokio::test]
    async fn updates_report_only_the_connection_that_changed() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let quiet = start(&log, "a.test", "connect").await;
        let busy = start(&log, "b.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;

        log.record_http_request(busy, "GET".into(), "http://b.test/".into())
            .await;
        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(ids(&delta.live), vec![busy]);
        assert_eq!(delta.live[0].http.as_ref().unwrap().method, "GET");
        assert_eq!(delta.live_stats.len(), 2);
        assert!(delta.revision > first.revision);
        assert_ne!(quiet, busy);
    }

    #[tokio::test]
    async fn finished_connections_leave_live_and_enter_recent() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = start(&log, "a.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;
        log.finish(id, true, None).await;

        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(delta.removed_live_ids, vec![id]);
        assert!(delta.live.is_empty() && delta.live_stats.is_empty());
        assert_eq!(ids(&delta.recent), vec![id]);
        assert_eq!(delta.recent_ids, vec![id]);
    }

    #[tokio::test]
    async fn recent_evictions_show_up_in_recent_ids() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let mut mirror = Mirror::default();
        let mut all = Vec::new();
        for index in 0..20 {
            let id = start(&log, &format!("h{index}.test"), "connect").await;
            log.finish(id, true, None).await;
            all.push(id);
            mirror.sync(&log, &filter).await;
        }
        assert_eq!(mirror.resets, 1);
        assert_eq!(ids(&mirror.recent), full(&log, &filter).await.1);
        assert_eq!(mirror.recent.len(), 16);
        assert!(!ids(&mirror.recent).contains(&all[0]));
    }

    #[tokio::test]
    async fn unusable_cursors_fall_back_to_full_lists() {
        let log = ConnectionLog::new(16);
        let other = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = start(&log, "a.test", "connect").await;
        let foreign = connections_changes(&other, &filter, None).await.cursor;
        let current = connections_changes(&log, &filter, None).await.cursor;
        let mut parts = current.split('-').map(str::to_owned).collect::<Vec<_>>();
        parts[1] = "999".into();
        let future = parts.join("-");

        for cursor in [foreign.as_str(), future.as_str(), "garbage", "1-2", ""] {
            let changes = connections_changes(&log, &filter, Some(cursor)).await;
            assert!(changes.reset, "cursor {cursor:?}");
            assert_eq!(ids(&changes.live), vec![id], "cursor {cursor:?}");
        }
    }

    #[tokio::test]
    async fn changing_the_memory_filter_invalidates_cursors() {
        let log = ConnectionLog::new(16);
        let open = ControlHttpCaptureFilter::default();
        let tcp = start(&log, "a.test", "connect").await;
        let udp = start(&log, "b.test", "udp").await;
        let first = connections_changes(&log, &open, None).await;
        assert_eq!(ids(&first.live), vec![tcp, udp]);

        let hide_udp = ControlHttpCaptureFilter {
            hide_udp: true,
            ..Default::default()
        };
        let narrowed = connections_changes(&log, &hide_udp, Some(&first.cursor)).await;
        assert!(narrowed.reset);
        assert_eq!(ids(&narrowed.live), vec![tcp]);
    }

    #[tokio::test]
    async fn a_connection_that_starts_passing_the_filter_is_sent_as_an_update() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter {
            only_http: true,
            ..Default::default()
        };
        let id = start(&log, "a.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;
        assert!(first.live.is_empty() && first.live_stats.is_empty());

        log.record_http_request(id, "GET".into(), "http://a.test/".into())
            .await;
        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(ids(&delta.live), vec![id]);
    }

    #[tokio::test]
    async fn cursors_older_than_the_removal_history_reset() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = connections_changes(&log, &filter, None).await;
        let kept = start(&log, "a.test", "connect").await;
        let mid = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!mid.reset);
        for _ in 0..4100 {
            let id = start(&log, "b.test", "connect").await;
            log.finish(id, true, None).await;
        }
        let stale = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(stale.reset);
        assert_eq!(ids(&stale.live), vec![kept]);
        let fresh = connections_changes(&log, &filter, Some(&mid.cursor)).await;
        assert!(fresh.reset);
        let current = connections_changes(&log, &filter, Some(&stale.cursor)).await;
        assert!(!current.reset);
    }

    #[tokio::test]
    async fn applying_deltas_matches_the_full_snapshot_and_legacy_cursor() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let mut mirror = Mirror::default();
        let mut legacy_cursor = None;
        let mut legacy_recent = Vec::<u64>::new();
        let mut open = Vec::new();
        for round in 0..30_u64 {
            open.push(start(&log, &format!("h{round}.test"), "connect").await);
            if round % 3 == 0 {
                log.record_http_request(open[0], "GET".into(), format!("http://h{round}.test/"))
                    .await;
            }
            if round % 2 == 1 {
                let id = open.remove(0);
                log.finish(id, round % 4 != 1, None).await;
            }
            mirror.sync(&log, &filter).await;

            let view = connections_view(log.snapshot_shared().await, &filter, None);
            assert_eq!(mirror.live.values().cloned().collect::<Vec<_>>(), {
                let mut live = view.live.clone();
                for connection in &mut live {
                    // Counters and durations are carried by the stats rows.
                    connection.duration_ms = mirror.live[&connection.id].duration_ms;
                }
                live
            });
            assert_eq!(ids(&mirror.recent), ids(&view.recent), "round {round}");

            // The older recent_after cursor keeps working beside the feed.
            let legacy = connections_view(
                log.snapshot_shared().await,
                &filter,
                legacy_cursor.as_deref(),
            );
            if let Some(order) = &legacy.recent_ids {
                legacy_recent.retain(|id| order.contains(id));
                for connection in &legacy.recent {
                    legacy_recent.insert(0, connection.id);
                }
                assert_eq!(&legacy_recent, order, "round {round}");
            } else {
                legacy_recent = ids(&legacy.recent);
            }
            legacy_cursor = legacy.recent_cursor;
        }
        assert_eq!(mirror.resets, 1);
    }
}

#[cfg(test)]
mod connections_view_tests {
    use super::*;
    use crate::runtime::ControlHttpCaptureFilter;
    use crate::runtime::stats::ConnectionLog;

    async fn finish(log: &Arc<ConnectionLog>, host: &str, kind: &str) -> u64 {
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                kind,
            )
            .await;
        let id = connection.id();
        log.finish(id, true, None).await;
        id
    }

    fn ids(connections: &[crate::runtime::ControlConnection]) -> Vec<u64> {
        connections.iter().map(|connection| connection.id).collect()
    }

    #[tokio::test]
    async fn recent_cursor_returns_only_newly_finished_connections() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = finish(&log, "a.test", "connect").await;
        let full = connections_view(log.snapshot_shared().await, &filter, None);
        assert_eq!(ids(&full.recent), vec![first]);
        assert!(full.recent_ids.is_none());
        let cursor = full.recent_cursor.unwrap();

        let unchanged = connections_view(log.snapshot_shared().await, &filter, Some(&cursor));
        assert!(unchanged.recent.is_empty());
        assert_eq!(unchanged.recent_ids, Some(vec![first]));
        assert_eq!(unchanged.recent_cursor.as_deref(), Some(cursor.as_str()));

        let second = finish(&log, "b.test", "connect").await;
        let delta = connections_view(log.snapshot_shared().await, &filter, Some(&cursor));
        assert_eq!(ids(&delta.recent), vec![second]);
        assert_eq!(delta.recent_ids, Some(vec![second, first]));
    }

    #[tokio::test]
    async fn foreign_or_future_cursors_fall_back_to_full_recent() {
        let log = ConnectionLog::new(16);
        let other = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = finish(&log, "a.test", "connect").await;
        let foreign = connections_view(other.snapshot_shared().await, &filter, None)
            .recent_cursor
            .unwrap();
        let current = connections_view(log.snapshot_shared().await, &filter, None)
            .recent_cursor
            .unwrap();
        let (epoch, _) = current.split_once('-').unwrap();
        let future = format!("{epoch}-99");

        for cursor in [foreign.as_str(), future.as_str(), "garbage"] {
            let view = connections_view(log.snapshot_shared().await, &filter, Some(cursor));
            assert_eq!(ids(&view.recent), vec![id], "cursor {cursor}");
            assert!(view.recent_ids.is_none(), "cursor {cursor}");
        }
    }

    #[tokio::test]
    async fn recent_ids_follow_the_memory_filter() {
        let log = ConnectionLog::new(16);
        let tcp = finish(&log, "a.test", "connect").await;
        let cursor = connections_view(
            log.snapshot_shared().await,
            &ControlHttpCaptureFilter::default(),
            None,
        )
        .recent_cursor
        .unwrap();
        let udp = finish(&log, "b.test", "udp").await;
        let hide_udp = ControlHttpCaptureFilter {
            hide_udp: true,
            ..Default::default()
        };

        let view = connections_view(log.snapshot_shared().await, &hide_udp, Some(&cursor));
        assert!(view.recent.is_empty());
        assert_eq!(view.recent_ids, Some(vec![tcp]));
        let full = connections_view(log.snapshot_shared().await, &hide_udp, None);
        assert_eq!(ids(&full.recent), vec![tcp]);
        assert_ne!(udp, tcp);
    }

    async fn start_for(
        log: &Arc<ConnectionLog>,
        host: &str,
        process: Option<(&str, u32)>,
    ) -> crate::runtime::stats::TrackedConnection {
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                "tun-tcp",
            )
            .await;
        let metadata = process.map(|(name, pid)| crate::runtime::ControlProcessMetadata {
            pid: Some(pid),
            uid: None,
            name: Some(name.into()),
            path: Some(format!("/mock/bin/{name}")),
            cgroup: None,
            container: None,
            lookup: "matched".into(),
        });
        log.set_process_metadata(connection.id(), metadata).await;
        connection
    }

    #[tokio::test]
    async fn processes_group_live_and_recent_connections() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = start_for(&log, "a.test", Some(("mock-browser", 20))).await;
        log.finish(first.id(), true, None).await;
        let _live = start_for(&log, "b.test", Some(("mock-browser", 10))).await;
        let _other = start_for(&log, "c.test", Some(("mock-agent", 30))).await;
        let unknown = start_for(&log, "d.test", None).await;
        log.finish(unknown.id(), true, None).await;

        let view = processes_view(&log.snapshot_shared().await, &filter);
        let names = view
            .processes
            .iter()
            .map(|process| process.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["mock-agent", "mock-browser", "Unknown"]);
        let browser = &view.processes[1];
        assert_eq!(browser.path.as_deref(), Some("/mock/bin/mock-browser"));
        assert_eq!(browser.pids, vec![10, 20]);
        assert_eq!(browser.active_connections, 1);
        assert_eq!(browser.total_connections, 2);
        assert_eq!(view.processes[2].active_connections, 0);
        assert!(view.processes[2].pids.is_empty());
    }
}

#[cfg(test)]
mod profile_diff_tests {
    use super::*;

    fn profile(source: &str) -> crate::profile::Profile {
        crate::profile::parse_str(source, &crate::profile::ParseOptions::default()).unwrap()
    }

    #[test]
    fn reports_duplicate_line_removal_in_unified_diff() {
        let before =
            profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let after = profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let (changes, diff) = profile_comparison(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0]["op"], "remove");
        assert!(diff.starts_with("--- original\n+++ effective\n"));
        assert!(diff.contains("@@"));
        assert!(diff.contains("-DOMAIN,a.test,DIRECT"));
    }

    #[test]
    fn redacts_credentials_in_changes_and_context() {
        let before = profile(
            "[General]\nhttp-api = mock-secret@127.0.0.1:6170\n[Proxy]\nnode = http, 192.0.2.1, 8080, password=mock-pass\n[Rule]\nFINAL,DIRECT\n",
        );
        let after = profile(
            "[General]\nhttp-api = mock-secret@127.0.0.1:6170\nhttp-listen = mock-user:mock-pass@127.0.0.1:18080\n[Proxy]\nnode = http, 192.0.2.1, 8080, password=mock-pass\n[Rule]\nFINAL,DIRECT\n",
        );
        let (changes, diff) = profile_comparison(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0]["text"],
            "http-listen = <redacted>@127.0.0.1:18080"
        );
        assert!(
            diff.contains(" http-api = <redacted>@127.0.0.1:6170"),
            "{diff}"
        );
        assert!(
            !diff.contains("mock-secret") && !diff.contains("mock-pass"),
            "{diff}"
        );
    }

    #[test]
    fn reports_reordered_lines_and_no_change() {
        let before = profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let after = profile("[Rule]\nDOMAIN,b.test,DIRECT\nDOMAIN,a.test,DIRECT\n");
        let (changes, diff) = profile_comparison(&before, &after);
        assert!(!changes.is_empty());
        assert!(diff.contains("@@"));
        let (changes, diff) = profile_comparison(&before, &before);
        assert!(changes.is_empty());
        assert!(diff.is_empty());
    }
}

fn profile_lines(profile: &crate::profile::Profile) -> Vec<String> {
    profile
        .sections
        .iter()
        .flat_map(|section| {
            std::iter::once(format!("[{}]", section.name))
                .chain(section.entries.iter().map(entry_text))
        })
        .collect()
}

fn entry_text(entry: &crate::profile::Entry) -> String {
    match entry {
        crate::profile::Entry::KeyValue { key, value, .. } => format!("{key} = {value}"),
        crate::profile::Entry::Named { name, body, .. } => format!("{name} = {body}"),
        crate::profile::Entry::List { value, .. } => value.clone(),
        crate::profile::Entry::Include { raw, .. }
        | crate::profile::Entry::Comment { text: raw, .. } => raw.clone(),
    }
}

fn futures_executor_block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

fn parse_stun_server(body: &Value) -> Result<(String, String, u16)> {
    let server = body
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("stun.cloudflare.com:3478");
    anyhow::ensure!(server.len() <= 253, "STUN server is too long");
    let parsed = reqwest::Url::parse(&format!("stun://{server}"))?;
    anyhow::ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.path().is_empty()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "STUN server must be host:port"
    );
    let host = parsed
        .host_str()
        .context("STUN server has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = parsed.port().unwrap_or(3478);
    anyhow::ensure!(port != 0, "STUN server port must be nonzero");
    Ok((server.to_string(), host.to_string(), port))
}

#[cfg(test)]
mod stun_server_tests {
    use super::*;

    #[test]
    fn unsupported_policy_tests_complete_with_supported_false() {
        let profile = crate::profile::parse_str(
            "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet\n\
             [Tailscale mock-tailnet]\nauth-key = mock-secret\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        );
        let error = engine
            .ensure_leaf_test_supported("Tailnet", crate::runtime::group::PolicyTestKind::NatType)
            .unwrap_err();
        assert_eq!(
            policy_test_error_value(7, "Tailnet", &error),
            serde_json::json!({
                "ok": false,
                "supported": false,
                "revision": 7,
                "policy": "Tailnet",
                "code": "policy.tailscale_private_only",
                "error": "NAT type test is unavailable for `Tailnet`: Tailscale without an exit node only reaches tailnet peers",
            })
        );
        // Other failures stay request errors, preserving coded error details.
        let error = anyhow::anyhow!("unknown policy `missing`");
        assert_eq!(
            policy_test_error_value(7, "missing", &error),
            serde_json::json!({"ok": false, "error": "unknown policy `missing`"})
        );
        let coded = anyhow::Error::new(
            crate::runtime::user_error::UserError::new(
                &crate::runtime::user_error::codes::PROFILE_GROUP_MEMBER_UNAVAILABLE,
            )
            .arg("group", "Group-A")
            .arg("member", "missing"),
        );
        let coded_value = policy_test_error_value(7, "missing", &coded);
        assert_eq!(coded_value["ok"], false);
        assert_eq!(coded_value["code"], "profile.group_member_unavailable");
        assert_eq!(coded_value["args"]["group"], "Group-A");
        assert_eq!(coded_value["args"]["member"], "missing");
    }

    #[test]
    fn accepts_default_and_bracketed_ipv6_server() {
        assert_eq!(
            parse_stun_server(&serde_json::json!({})).unwrap(),
            (
                "stun.cloudflare.com:3478".into(),
                "stun.cloudflare.com".into(),
                3478
            )
        );
        assert_eq!(
            parse_stun_server(&serde_json::json!({"server":"[::1]:19302"})).unwrap(),
            ("[::1]:19302".into(), "::1".into(), 19302)
        );
    }

    #[test]
    fn rejects_stun_server_credentials_and_paths() {
        for server in [
            "user@host:3478",
            "host:3478/path",
            "host:3478?x=1",
            "host:0",
        ] {
            assert!(parse_stun_server(&serde_json::json!({"server":server})).is_err());
        }
    }
}
