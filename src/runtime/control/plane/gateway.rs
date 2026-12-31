use super::*;
use crate::runtime::capture::gateway::{GatewayConfig, GatewayPlan};

impl ControlPlane {
    pub(super) fn gateway_status(&self, snapshot: &RuntimeSnapshot) -> Option<GatewayPlan> {
        let error = self
            .transparent
            .gateway_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut plan = snapshot
            .gateway
            .as_ref()
            .map(|gateway| gateway.effective_plan());
        if plan.is_none() && (error.is_some() || self.transparent.gateway_config().is_some()) {
            plan = GatewayPlan::compile(&snapshot.profile, &GatewayConfig::default()).ok();
        }
        if let Some(plan) = &mut plan {
            plan.capture_ipv6_enabled = self.transparent.capture_ipv6_enabled;
            plan.last_error = error;
        }
        plan
    }

    /// Change admission on an already attached host-owned TUN, without restarting Core.
    pub async fn set_gateway(&self, enabled: bool) -> Result<GatewayPlan> {
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = enabled;
            bail!("hot gateway control requires a macOS or Windows managed TUN")
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            let _reload_guard = self.reload_lock.lock().await;
            let result = self.change_managed_gateway_locked(enabled).await;
            let mut error = self
                .transparent
                .gateway_error
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *error = result
                .as_ref()
                .err()
                .map(|error| format!("{error:#}").chars().take(2048).collect());
            drop(error);
            match result {
                Ok(()) => {
                    let status = self
                        .gateway_status(&self.current())
                        .context("gateway status unavailable")?;
                    self.events.publish("gateway.changed", &status);
                    Ok(status)
                }
                Err(error) => {
                    self.events.publish(
                        "gateway.change-failed",
                        serde_json::json!({"enabled":enabled}),
                    );
                    Err(error)
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn change_managed_gateway_locked(&self, enabled: bool) -> Result<()> {
        let config = self
            .transparent
            .gateway_config()
            .context("gateway requires an attached managed TUN")?;
        let next = config.with_gateway_enabled(enabled)?;
        // Close admission before fallible validation, including when revalidating an enabled gateway.
        config.disable_managed_gateway();
        let disabled = config.with_gateway_enabled(false)?;
        if !enabled {
            // Turning admission off never depends on parsing a concurrently edited Profile.
            self.transparent
                .gateway_config
                .store(Some(Arc::new(disabled)));
            self.current().client_metadata.invalidate();
            return Ok(());
        }
        if let Err(error) = self
            .set_embedded_tun_gateway_locked(Some(next.clone()))
            .await
        {
            self.transparent
                .gateway_config
                .store(Some(Arc::new(disabled)));
            return Err(error);
        }
        next.enable_managed_gateway();
        self.current().client_metadata.invalidate();
        Ok(())
    }
}
