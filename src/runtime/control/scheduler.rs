use super::ControlPlane;
use crate::runtime::provider::refresh::{
    RULESET_REFRESH_INTERVAL, retry_backoff, scheduled_delay, scheduled_delay_after_success,
};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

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
        if let Err(error) = plane.refresh_managed_profile(false).await {
            tracing::warn!(error = %error, "managed profile refresh failed");
        }
    }
}

pub(crate) async fn run_provider_refresh_scheduler(plane: Arc<ControlPlane>) {
    let mut retry_delay = None;
    let mut refresh_succeeded = false;
    loop {
        let plan = plane.current().provider_refresh;
        if !plan.enabled() {
            plane.provider_refresh_state.disable(plan);
            plane.provider_refresh_notify.notified().await;
            retry_delay = None;
            refresh_succeeded = false;
            continue;
        }

        let retrying = retry_delay.is_some();
        let (delay, backoff) = match retry_delay.take() {
            Some(delay) => (delay, Some(delay)),
            None if refresh_succeeded => match scheduled_delay_after_success(plan) {
                Some(delay) => (delay, None),
                None => {
                    plane.provider_refresh_state.disable(plan);
                    plane.provider_refresh_notify.notified().await;
                    refresh_succeeded = false;
                    continue;
                }
            },
            None => match scheduled_delay(plan) {
                Some(delay) => (delay, None),
                None => {
                    plane.provider_refresh_state.disable(plan);
                    plane.provider_refresh_notify.notified().await;
                    refresh_succeeded = false;
                    continue;
                }
            },
        };
        plane.provider_refresh_state.schedule(plan, delay, backoff);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = plane.provider_refresh_notify.notified() => {
                retry_delay = None;
                refresh_succeeded = false;
                continue;
            }
        }

        let _refresh_guard = plane.provider_refresh_lock.lock().await;
        plane.provider_refresh_state.begin_attempt();
        match plane.refresh_providers(retrying, None).await {
            Ok(reload) => {
                plane.provider_refresh_state.record_success();
                retry_delay = None;
                refresh_succeeded = true;
                plane.events.publish("provider.refresh-succeeded", &reload);
                info!(
                    revision = reload.revision,
                    attempts_total = plane.provider_refresh_status().attempts_total,
                    successes_total = plane.provider_refresh_status().successes_total,
                    "provider refresh completed"
                );
            }
            Err(error) => {
                refresh_succeeded = false;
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
pub(super) const GROUP_RUNTIME_PERSIST_INTERVAL: Duration = Duration::from_secs(30);

pub(super) fn group_runtime_persist_due(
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
