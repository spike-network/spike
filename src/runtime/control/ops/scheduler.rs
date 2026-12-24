use super::ControlPlane;
use crate::runtime::provider::refresh::{scheduled_delay, scheduled_delay_after_success};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Notify;
use tracing::{error, info, warn};

/// Deliver queued script events and fire cron scripts for the active runtime.
pub(crate) async fn run_script_scheduler(plane: Arc<ControlPlane>) {
    let mut events = plane.take_script_events();
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_slot = crate::runtime::script::current_cron_slot(SystemTime::now());
    loop {
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else { return; };
                event.snapshot.scripts.fire_event(event.name, event.data).await;
            }
            _ = interval.tick() => {
                let now = SystemTime::now();
                let slot = crate::runtime::script::current_cron_slot(now);
                if slot != last_slot {
                    last_slot = slot;
                    let snapshot = plane.current();
                    snapshot.scripts.fire_due_crons(now).await;
                }
            }
        }
    }
}

impl ControlPlane {
    /// Host wake hint, not a forced refresh or a reset of retry state.
    #[doc(hidden)]
    pub fn resume_resource_schedulers(&self) {
        self.resource_resume_notify.notify_waiters();
    }

    async fn run_managed_profile_loop(self: Arc<Self>) {
        loop {
            let configured = crate::profile::ManagedConfig::from_profile(&self.current().profile);
            let Ok(Some(managed)) = configured else {
                self.managed_notify.notified().await;
                continue;
            };
            let jitter = Duration::from_millis(rand::random::<u64>() % 5_000);
            tokio::select! {
                _ = wait_resource_refresh(managed.interval.saturating_add(jitter), &self.resource_resume_notify, SystemTime::now) => {}
                _ = self.managed_notify.notified() => continue,
            }
            if let Err(error) = self.refresh_managed_profile(false).await {
                tracing::warn!(error = %error, "managed profile refresh failed");
            }
        }
    }

    async fn run_provider_refresh_loop(self: Arc<Self>) {
        let mut retry_delay = None;
        let mut refresh_succeeded = false;
        loop {
            let plan = self.current().provider_refresh;
            if !plan.enabled() {
                self.provider_refresh_state.disable(plan);
                self.provider_refresh_notify.notified().await;
                retry_delay = None;
                refresh_succeeded = false;
                continue;
            }

            let (delay, backoff) = match retry_delay.take() {
                Some(delay) => (delay, Some(delay)),
                None if refresh_succeeded => match scheduled_delay_after_success(plan) {
                    Some(delay) => (delay, None),
                    None => {
                        self.provider_refresh_state.disable(plan);
                        self.provider_refresh_notify.notified().await;
                        refresh_succeeded = false;
                        continue;
                    }
                },
                None => match scheduled_delay(plan) {
                    Some(delay) => (delay, None),
                    None => {
                        self.provider_refresh_state.disable(plan);
                        self.provider_refresh_notify.notified().await;
                        refresh_succeeded = false;
                        continue;
                    }
                },
            };
            self.provider_refresh_state.schedule(plan, delay, backoff);
            tokio::select! {
                _ = wait_resource_refresh(delay, &self.resource_resume_notify, SystemTime::now) => {}
                _ = self.provider_refresh_notify.notified() => {
                    retry_delay = None;
                    refresh_succeeded = false;
                    continue;
                }
            }

            self.provider_refresh_state.begin_attempt();
            let (error, partial) = match self.refresh_due_providers().await {
                Ok(outcome) => {
                    if let Some(reload) = &outcome.reload {
                        info!(
                            revision = reload.revision,
                            failed = outcome.failures.len(),
                            "provider refresh completed"
                        );
                    }
                    if outcome.failures.is_empty() {
                        self.provider_refresh_state.record_success();
                        self.events.publish(
                            "provider.refresh-round-succeeded",
                            serde_json::json!({
                                "revision": outcome.reload.as_ref().map(|reload| reload.revision),
                            }),
                        );
                        retry_delay = None;
                        refresh_succeeded = true;
                        continue;
                    }
                    let error = anyhow::anyhow!(
                        "failed to refresh {} external resource(s): {}",
                        outcome.failures.len(),
                        outcome.failures.join("; ")
                    );
                    (error, outcome.reload.is_some())
                }
                Err(error) => (error, false),
            };
            refresh_succeeded = false;
            let consecutive_failures = self.provider_refresh_state.record_failure();
            let backoff = plan.retry_backoff(consecutive_failures);
            retry_delay = Some(backoff);
            self.events.publish(
                "provider.refresh-round-failed",
                serde_json::json!({
                    "error": format!("{error:#}"),
                    "consecutive_failures": consecutive_failures,
                    "backoff_seconds": backoff.as_secs(),
                    "partial": partial,
                }),
            );
            error!(
                error = %error,
                consecutive_failures,
                backoff_seconds = backoff.as_secs(),
                "provider refresh failed; keeping previous resources"
            );
        }
    }

    async fn run_group_runtime_loop(self: Arc<Self>) {
        const TICK: Duration = Duration::from_secs(1);
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut persisted = None;
        let mut last_attempt = None;
        loop {
            interval.tick().await;
            let snapshot = self.state.load_full();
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
            let stores = self.current_stores();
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
}

// A host may suspend its monotonic clock during sleep. Recheck the original
// wall-time deadline on wake without restarting an interval or backoff.
async fn wait_resource_refresh(delay: Duration, resume: &Notify, now: impl Fn() -> SystemTime) {
    let started = now();
    let mut remaining = delay;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(remaining) => return,
            _ = resume.notified() => {
                remaining = delay.saturating_sub(now().duration_since(started).unwrap_or_default());
                if remaining.is_zero() { return; }
            }
        }
    }
}

pub(crate) async fn run_managed_profile_scheduler(plane: Arc<ControlPlane>) {
    plane.run_managed_profile_loop().await;
}

pub(crate) async fn run_provider_refresh_scheduler(plane: Arc<ControlPlane>) {
    plane.run_provider_refresh_loop().await;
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
    plane.run_group_runtime_loop().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Wall time that follows the paused runtime clock from `started`,
    /// plus the seconds the test reports as spent suspended.
    fn clock(started: tokio::time::Instant, suspended: Arc<AtomicU64>) -> impl Fn() -> SystemTime {
        move || {
            SystemTime::UNIX_EPOCH
                + started.elapsed()
                + Duration::from_secs(suspended.load(Ordering::Relaxed))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wake_releases_all_due_resource_waiters() {
        let resume = Arc::new(Notify::new());
        let suspended = Arc::new(AtomicU64::new(0));
        let tasks = [60, 90].map(|seconds| {
            let resume = resume.clone();
            let now = clock(tokio::time::Instant::now(), suspended.clone());
            tokio::spawn(async move {
                wait_resource_refresh(Duration::from_secs(seconds), &resume, now).await;
            })
        });
        tokio::task::yield_now().await;
        assert!(tasks.iter().all(|task| !task.is_finished()));
        suspended.store(120, Ordering::Relaxed);
        resume.notify_waiters();
        tokio::task::yield_now().await;
        assert!(tasks.iter().all(tokio::task::JoinHandle::is_finished));
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn early_wakes_preserve_the_original_interval_or_backoff_deadline() {
        let resume = Arc::new(Notify::new());
        let suspended = Arc::new(AtomicU64::new(0));
        let now = clock(tokio::time::Instant::now(), suspended.clone());
        let task = {
            let resume = resume.clone();
            tokio::spawn(async move {
                wait_resource_refresh(Duration::from_secs(100), &resume, now).await;
            })
        };
        tokio::task::yield_now().await;
        suspended.store(60, Ordering::Relaxed);
        resume.notify_waiters();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(10)).await;
        resume.notify_waiters();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn resource_wait_without_wake_keeps_its_normal_timer() {
        let resume = Arc::new(Notify::new());
        let task = {
            let resume = resume.clone();
            tokio::spawn(async move {
                wait_resource_refresh(Duration::from_secs(60), &resume, SystemTime::now).await;
            })
        };
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        task.await.unwrap();
    }
}
