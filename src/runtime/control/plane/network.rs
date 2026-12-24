//! Network context rebinding, system wake handling, and security bans.

use super::*;

impl ControlPlane {
    test_support_fn! {
        pub(crate) async fn handle_network_change(&self, source: &str) {
            self.handle_network_change_inner(source, false).await;
        }
    }

    /// Applies a default-network change the host observed. Android apps
    /// cannot subscribe to route netlink, so the host forwards its
    /// connectivity callbacks here.
    #[cfg(target_os = "android")]
    pub async fn notify_host_network_change(&self) {
        self.handle_network_change("host").await;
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

    test_support_fn! {
        pub(crate) fn network_change_status(&self) -> crate::runtime::ControlNetworkChange {
            let last = self
                .last_network_change
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            crate::runtime::ControlNetworkChange {
                supported: cfg!(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    windows
                )),
                events_total: self.network_change_events.load(Ordering::Relaxed),
                last_changed_unix_ms: last.as_ref().map(|(changed_at, _)| *changed_at),
                last_source: last.map(|(_, source)| source),
            }
        }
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

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows,
        test
    ))]
    async fn handle_network_change_inner(&self, source: &str, system_wake: bool) {
        crate::runtime::network::note_path_change();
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
    pub(in crate::runtime::control) async fn refresh_capture_network(
        &self,
    ) -> Result<Option<(String, String, bool)>> {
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
            let plan = gateway.effective_plan();
            routes
                .lock()
                .map_err(|_| anyhow::anyhow!("TUN route manager lock is poisoned"))?
                .rebind(&current.profile, &plan, &next_name)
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
            .with_refreshed_outlet(next_binding, next_name.clone());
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
        let dns_servers = snap.dns.configured_server_strings();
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

    pub(in crate::runtime::control) fn is_control_source_banned(
        &self,
        address: std::net::IpAddr,
    ) -> bool {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_banned(address, tokio::time::Instant::now())
    }

    pub(in crate::runtime::control) fn record_control_auth_failure(
        &self,
        address: std::net::IpAddr,
    ) -> bool {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_failure(address, tokio::time::Instant::now())
    }

    pub(in crate::runtime::control) fn clear_control_source_ban(&self, address: std::net::IpAddr) {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_source(address);
    }

    pub(in crate::runtime::control) fn active_security_bans(
        &self,
    ) -> Vec<super::security_ban::ActiveBan> {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active(tokio::time::Instant::now())
    }

    pub(in crate::runtime::control) fn clear_all_security_bans(&self) -> usize {
        self.security_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_all()
    }
}
