//! Bounded asynchronous proxy-group probe tasks for web/API controllers.

use crate::runtime::dns::DnsResolver;
use crate::runtime::group::{
    GROUP_PROBE_CONCURRENCY, PolicyEngine, ProbeBatchCoverage, ProbeTarget, selection_first,
};
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::policy::GroupDef;
use crate::runtime::{
    CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION, ControlGroupTestResult, ControlGroupTestTask,
    ControlGroupTestTaskStatus, ControlGroupTestTasks,
};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

struct TaskEntry {
    task: ControlGroupTestTask,
    cancel: watch::Sender<bool>,
}

struct GroupTestRun {
    engine: Arc<PolicyEngine>,
    resolver: Arc<DnsResolver>,
    definition: GroupDef,
    /// Expanded effective transports, retaining their membership paths.
    leaves: Vec<ProbeTarget>,
    /// Current selection path at request time; its leaves are probed first.
    selection: Vec<String>,
    testing_all: bool,
    cancellation: watch::Receiver<bool>,
}

struct TaskState {
    revision: u64,
    tasks: BTreeMap<u64, TaskEntry>,
    order: VecDeque<u64>,
}

pub(crate) struct GroupTestTaskManager {
    next_id: AtomicU64,
    task_namespace: String,
    state: Mutex<TaskState>,
    active: Arc<Semaphore>,
    events: Arc<RuntimeEventLog>,
    max_recent: usize,
    max_pending: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GroupTestTaskMetricsSnapshot {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub failed: usize,
}

#[derive(Debug, Serialize)]
struct GroupTestProgressEvent {
    schema_version: u32,
    id: u64,
    revision: u64,
    task_namespace: String,
    update_sequence: u64,
    group: String,
    total: usize,
    completed: usize,
    result: ControlGroupTestResult,
}

impl GroupTestTaskManager {
    pub(crate) fn new(
        events: Arc<RuntimeEventLog>,
        max_recent: usize,
        max_active: usize,
        revision: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            task_namespace: format!(
                "{}-{}-{}",
                std::process::id(),
                unix_time_ms(),
                NEXT_TASK_NAMESPACE.fetch_add(1, Ordering::Relaxed)
            ),
            state: Mutex::new(TaskState {
                revision,
                tasks: BTreeMap::new(),
                order: VecDeque::new(),
            }),
            active: Arc::new(Semaphore::new(max_active.max(1))),
            events,
            max_recent: max_recent.max(16),
            max_pending: max_recent.max(max_active).max(16),
        })
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        engine: Arc<PolicyEngine>,
        resolver: Arc<DnsResolver>,
        revision: u64,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTestTask> {
        let definition = engine
            .find_group(group)
            .cloned()
            .with_context(|| format!("unknown group `{group}`"))?;
        let (requested, configured, testing_all) = group_members(&engine, &definition, member)?;
        // Nested groups expand to a flat leaf list; de-duped for a global pool.
        let leaves = engine
            .expand_group_probe_targets(&definition, configured)
            .await?;
        let total = leaves.len();
        if total == 0 {
            bail!("group `{}` has no probe targets", definition.name);
        }
        let selection = engine.current_selection_path(&definition).await;
        // Multi-leaf runs report as full-group results (no single member filter on UI merge).
        let member = if leaves.len() == 1
            && requested
                .as_ref()
                .is_some_and(|name| name.eq(&leaves[0].member))
        {
            requested.clone()
        } else if leaves.len() == 1 {
            Some(leaves[0].member.clone())
        } else {
            None
        };
        let (id, task, receiver) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.revision != revision {
                bail!(
                    "runtime changed from revision {revision} to {}; retry the group test",
                    state.revision
                );
            }
            if let Some(existing) = state.tasks.values().find_map(|entry| {
                (!task_status_is_terminal(entry.task.status)
                    && entry.task.revision == revision
                    && entry.task.group == definition.name
                    && entry.task.requested_member == requested)
                    .then(|| entry.task.clone())
            }) {
                return Ok(existing);
            }
            let pending = state
                .tasks
                .values()
                .filter(|entry| !task_status_is_terminal(entry.task.status))
                .count();
            if pending >= self.max_pending {
                bail!(
                    "group test queue is full ({pending} unfinished tasks; limit {})",
                    self.max_pending
                );
            }
            prune_completed(&mut state, self.max_recent);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (cancel, receiver) = watch::channel(false);
            let task = ControlGroupTestTask {
                schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
                id,
                revision,
                task_namespace: self.task_namespace.clone(),
                update_sequence: 1,
                group: definition.name.clone(),
                member,
                requested_member: requested,
                targets: leaves.iter().map(|target| target.member.clone()).collect(),
                status: ControlGroupTestTaskStatus::Queued,
                cancel_requested: false,
                created_at_unix_ms: unix_time_ms(),
                started_at_unix_ms: None,
                completed_at_unix_ms: None,
                total,
                completed: 0,
                result_ok: None,
                results: Vec::with_capacity(total),
                error: None,
                error_code: None,
            };
            state.order.push_back(id);
            state.tasks.insert(
                id,
                TaskEntry {
                    task: task.clone(),
                    cancel,
                },
            );
            (id, task, receiver)
        };
        self.events.publish("group-test.queued", &task);
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            manager
                .run(
                    id,
                    GroupTestRun {
                        engine,
                        resolver,
                        definition,
                        leaves,
                        selection,
                        testing_all,
                        cancellation: receiver,
                    },
                )
                .await;
        });
        Ok(task)
    }

    pub(crate) fn activate_revision(&self, revision: u64) {
        let cancelled = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.revision = revision;
            state
                .tasks
                .values_mut()
                .filter_map(|entry| {
                    if entry.task.revision == revision
                        || !matches!(
                            entry.task.status,
                            ControlGroupTestTaskStatus::Queued
                                | ControlGroupTestTaskStatus::Running
                        )
                    {
                        return None;
                    }
                    entry.task.cancel_requested = true;
                    entry.task.update_sequence = entry.task.update_sequence.saturating_add(1);
                    entry.cancel.send_replace(true);
                    Some(entry.task.clone())
                })
                .collect::<Vec<_>>()
        };
        for task in cancelled {
            self.events.publish("group-test.cancel-requested", &task);
        }
    }

    pub(crate) fn get(&self, id: u64) -> Option<ControlGroupTestTask> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .tasks
            .get(&id)
            .map(|entry| entry.task.clone())
    }

    pub(crate) fn list(&self, limit: usize) -> ControlGroupTestTasks {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let active_tasks = state
            .order
            .iter()
            .rev()
            .filter_map(|id| state.tasks.get(id))
            .filter(|entry| !task_status_is_terminal(entry.task.status))
            .map(|entry| entry.task.clone())
            .collect();
        let tasks = state
            .order
            .iter()
            .rev()
            .filter_map(|id| state.tasks.get(id).map(|entry| entry.task.clone()))
            .take(limit)
            .collect();
        ControlGroupTestTasks {
            schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
            ok: true,
            task_namespace: self.task_namespace.clone(),
            active_tasks,
            tasks,
        }
    }

    pub(crate) fn cancel(&self, id: u64) -> Option<ControlGroupTestTask> {
        let (task, newly_requested) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state.tasks.get_mut(&id)?;
            let mut newly_requested = false;
            if matches!(
                entry.task.status,
                ControlGroupTestTaskStatus::Queued | ControlGroupTestTaskStatus::Running
            ) && !entry.task.cancel_requested
            {
                entry.task.cancel_requested = true;
                entry.task.update_sequence = entry.task.update_sequence.saturating_add(1);
                entry.cancel.send_replace(true);
                newly_requested = true;
            }
            (entry.task.clone(), newly_requested)
        };
        if newly_requested {
            self.events.publish("group-test.cancel-requested", &task);
        }
        Some(task)
    }

    pub(crate) fn metrics(&self) -> GroupTestTaskMetricsSnapshot {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut metrics = GroupTestTaskMetricsSnapshot {
            queued: 0,
            running: 0,
            completed: 0,
            cancelled: 0,
            failed: 0,
        };
        for entry in state.tasks.values() {
            match entry.task.status {
                ControlGroupTestTaskStatus::Queued => {
                    metrics.queued = metrics.queued.saturating_add(1)
                }
                ControlGroupTestTaskStatus::Running => {
                    metrics.running = metrics.running.saturating_add(1)
                }
                ControlGroupTestTaskStatus::Completed => {
                    metrics.completed = metrics.completed.saturating_add(1)
                }
                ControlGroupTestTaskStatus::Cancelled => {
                    metrics.cancelled = metrics.cancelled.saturating_add(1)
                }
                ControlGroupTestTaskStatus::Failed => {
                    metrics.failed = metrics.failed.saturating_add(1)
                }
            }
        }
        metrics
    }

    async fn run(self: Arc<Self>, id: u64, run: GroupTestRun) {
        let GroupTestRun {
            engine,
            resolver,
            definition,
            leaves,
            selection,
            testing_all,
            mut cancellation,
        } = run;
        let permit = tokio::select! {
            permit = Arc::clone(&self.active).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => {
                    self.fail(id, "group test scheduler stopped");
                    return;
                }
            },
            _ = wait_for_cancellation(&mut cancellation) => {
                self.cancelled(id);
                return;
            }
        };
        let running = self.update(id, |task| {
            task.status = ControlGroupTestTaskStatus::Running;
            task.started_at_unix_ms = Some(unix_time_ms());
        });
        if let Some(running) = running {
            self.events.publish("group-test.started", &running);
        }

        // Flat global leaf pool: up to GROUP_PROBE_CONCURRENCY probes in flight.
        let coverage = ProbeBatchCoverage::from_targets(&leaves);
        let mut pending = selection_first(leaves, &selection).into_iter();
        let group = Arc::new(definition.clone());
        let mut probes = JoinSet::new();
        let mut indexed_results = Vec::new();
        let mut cancelled = false;

        for _ in 0..GROUP_PROBE_CONCURRENCY {
            let Some((index, member)) = pending.next() else {
                break;
            };
            spawn_leaf_probe(
                &mut probes,
                Arc::clone(&engine),
                Arc::clone(&group),
                Arc::clone(&resolver),
                index,
                member,
            );
        }

        while !probes.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_cancellation(&mut cancellation) => {
                    cancelled = true;
                    probes.abort_all();
                    while probes.join_next().await.is_some() {}
                    break;
                }
                joined = probes.join_next() => {
                    match joined {
                        Some(Ok((index, result))) => {
                            indexed_results.push((index, result.clone()));
                            let progress = self.record_progress(id, result);
                            if let Some(progress) = progress {
                                self.events.publish("group-test.progress", &progress);
                            }
                            if let Some((index, member)) = pending.next() {
                                spawn_leaf_probe(
                                    &mut probes,
                                    Arc::clone(&engine),
                                    Arc::clone(&group),
                                    Arc::clone(&resolver),
                                    index,
                                    member,
                                );
                            }
                        }
                        Some(Err(error)) if error.is_cancelled() => {}
                        Some(Err(error)) => {
                            drop(permit);
                            self.fail(id, &format!("group probe task failed: {error}"));
                            return;
                        }
                        None => break,
                    }
                }
            }
        }
        drop(permit);

        if cancelled || *cancellation.borrow() {
            self.cancelled(id);
            return;
        }
        if testing_all {
            engine.finalize_probe_batch(&definition, &coverage).await;
        }
        indexed_results.sort_by_key(|(index, _)| *index);
        let results = indexed_results
            .into_iter()
            .map(|(_, result)| result)
            .collect::<Vec<_>>();
        let result_ok = results.iter().all(|result| result.ok);
        let completed = self.update(id, move |task| {
            task.status = ControlGroupTestTaskStatus::Completed;
            task.completed_at_unix_ms = Some(unix_time_ms());
            task.completed = task.total;
            task.result_ok = Some(result_ok);
            task.results = results;
        });
        if let Some(completed) = completed {
            self.events.publish("group-test.completed", &completed);
        }
    }

    fn record_progress(
        &self,
        id: u64,
        result: ControlGroupTestResult,
    ) -> Option<GroupTestProgressEvent> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.tasks.get_mut(&id)?;
        entry.task.completed = entry.task.completed.saturating_add(1);
        entry.task.update_sequence = entry.task.update_sequence.saturating_add(1);
        let progress = should_publish_progress(entry.task.completed, entry.task.total).then(|| {
            GroupTestProgressEvent {
                schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
                id: entry.task.id,
                revision: entry.task.revision,
                task_namespace: entry.task.task_namespace.clone(),
                update_sequence: entry.task.update_sequence,
                group: entry.task.group.clone(),
                total: entry.task.total,
                completed: entry.task.completed,
                result: result.clone(),
            }
        });
        entry.task.results.push(result);
        progress
    }

    fn update(
        &self,
        id: u64,
        update: impl FnOnce(&mut ControlGroupTestTask),
    ) -> Option<ControlGroupTestTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.tasks.get_mut(&id)?;
        update(&mut entry.task);
        entry.task.update_sequence = entry.task.update_sequence.saturating_add(1);
        Some(entry.task.clone())
    }

    fn cancelled(&self, id: u64) {
        let cancelled = self.update(id, |task| {
            task.status = ControlGroupTestTaskStatus::Cancelled;
            task.cancel_requested = true;
            task.completed_at_unix_ms = Some(unix_time_ms());
        });
        if let Some(cancelled) = cancelled {
            self.events.publish("group-test.cancelled", &cancelled);
        }
    }

    fn fail(&self, id: u64, error: &str) {
        let failed = self.update(id, |task| {
            task.status = ControlGroupTestTaskStatus::Failed;
            task.completed_at_unix_ms = Some(unix_time_ms());
            task.error = Some(error.to_string());
            task.error_code = crate::runtime::user_error::status_message_code(error);
        });
        if let Some(failed) = failed {
            self.events.publish("group-test.failed", &failed);
        }
    }
}

const GROUP_TEST_PROGRESS_EVENT_INTERVAL: usize = 32;
static NEXT_TASK_NAMESPACE: AtomicU64 = AtomicU64::new(1);

fn task_status_is_terminal(status: ControlGroupTestTaskStatus) -> bool {
    matches!(
        status,
        ControlGroupTestTaskStatus::Completed
            | ControlGroupTestTaskStatus::Cancelled
            | ControlGroupTestTaskStatus::Failed
    )
}

fn should_publish_progress(completed: usize, total: usize) -> bool {
    completed == 1
        || completed == total
        || completed.is_multiple_of(GROUP_TEST_PROGRESS_EVENT_INTERVAL)
}

#[cfg(test)]
mod progress_event_tests {
    use super::{GroupTestProgressEvent, should_publish_progress};
    use crate::runtime::{CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION, ControlGroupTestResult};

    #[test]
    fn large_group_tests_publish_bounded_progress_snapshots() {
        let published = (1..=1_000)
            .filter(|completed| should_publish_progress(*completed, 1_000))
            .count();

        assert_eq!(published, 33);
    }

    #[test]
    fn progress_event_contains_one_incremental_result() {
        let event = GroupTestProgressEvent {
            schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
            id: 7,
            revision: 3,
            task_namespace: "test-namespace".into(),
            update_sequence: 4,
            group: "Auto".into(),
            total: 1_000,
            completed: 512,
            result: ControlGroupTestResult {
                member: "Node".into(),
                paths: vec![vec!["Auto".into(), "Node".into()]],
                underlying: None,
                ok: true,
                latency_ms: Some(20),
                error: None,
                tested_at_unix_ms: Some(1),
                udp_ok: None,
                udp_latency_ms: None,
                udp_error: None,
                udp_error_code: None,
                error_code: None,
            },
        };

        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["completed"], 512);
        assert_eq!(value["result"]["member"], "Node");
        assert!(value.get("results").is_none());
    }
}

fn group_members(
    engine: &PolicyEngine,
    definition: &GroupDef,
    requested: Option<&str>,
) -> Result<(Option<String>, Vec<String>, bool)> {
    if let Some(requested) = requested {
        let member = engine
            .group_member(definition, requested)
            .with_context(|| {
                format!(
                    "`{requested}` is not a member of group `{}`",
                    definition.name
                )
            })?;
        return Ok((Some(member.clone()), vec![member], false));
    }
    let mut members = definition.members.clone();
    if let Some(default) = &definition.default_member
        && !members.iter().any(|member| member == default)
    {
        members.push(default.clone());
    }
    if members.is_empty() {
        bail!("group `{}` has no members", definition.name);
    }
    Ok((None, members, true))
}

fn spawn_leaf_probe(
    probes: &mut JoinSet<(usize, ControlGroupTestResult)>,
    engine: Arc<PolicyEngine>,
    group: Arc<GroupDef>,
    resolver: Arc<DnsResolver>,
    index: usize,
    target: ProbeTarget,
) {
    probes.spawn(async move {
        let started = Instant::now();
        let (outcome, udp) = engine
            .probe_target_health(group.as_ref(), &target, Some(resolver))
            .await;
        let member = target.member;
        let result = match outcome {
            Ok(latency_ms) => ControlGroupTestResult {
                member,
                paths: target.paths,
                underlying: target.leaf.underlying,
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
                error_code: None,
                tested_at_unix_ms: Some(unix_time_ms()),
                udp_ok: udp.as_ref().map(|udp| udp.ok),
                udp_latency_ms: udp.as_ref().and_then(|udp| udp.latency_ms),
                udp_error_code: udp_error_code(udp.as_ref()),
                udp_error: udp.and_then(|udp| udp.error),
            },
            Err(error) => ControlGroupTestResult {
                member,
                paths: target.paths,
                underlying: target.leaf.underlying,
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                error: Some(format!("{error:#}")),
                error_code: crate::runtime::user_error::status_error_code(&error),
                tested_at_unix_ms: Some(unix_time_ms()),
                udp_ok: udp.as_ref().map(|udp| udp.ok),
                udp_latency_ms: udp.as_ref().and_then(|udp| udp.latency_ms),
                udp_error_code: udp_error_code(udp.as_ref()),
                udp_error: udp.and_then(|udp| udp.error),
            },
        };
        (index, result)
    });
}

fn udp_error_code(udp: Option<&crate::runtime::group::GroupUdpProbeResult>) -> Option<String> {
    udp.and_then(|udp| udp.error.as_deref())
        .and_then(crate::runtime::user_error::status_message_code)
}

async fn wait_for_cancellation(cancellation: &mut watch::Receiver<bool>) {
    loop {
        if *cancellation.borrow_and_update() {
            return;
        }
        if cancellation.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn prune_completed(state: &mut TaskState, max_recent: usize) {
    while state.order.len() >= max_recent {
        let Some(position) = state.order.iter().position(|id| {
            state.tasks.get(id).is_some_and(|entry| {
                matches!(
                    entry.task.status,
                    ControlGroupTestTaskStatus::Completed
                        | ControlGroupTestTaskStatus::Cancelled
                        | ControlGroupTestTaskStatus::Failed
                )
            })
        }) else {
            break;
        };
        if let Some(id) = state.order.remove(position) {
            state.tasks.remove(&id);
        }
    }
}

pub(crate) fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::PolicyTable;
    use std::time::Duration;

    fn engine() -> Arc<PolicyEngine> {
        let profile = parse_str(
            "[Proxy Group]\nG = select, DIRECT, REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap())
    }

    fn nested_engine() -> Arc<PolicyEngine> {
        let profile = parse_str(
            "[Proxy Group]\nParent = select, Child\nChild = select, DIRECT, REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap())
    }

    #[tokio::test]
    async fn duplicate_active_requests_reuse_the_same_task() {
        let events = RuntimeEventLog::new(64);
        let manager = GroupTestTaskManager::new(events, 16, 1, 1);
        let permit = Arc::clone(&manager.active).acquire_owned().await.unwrap();
        let first = manager
            .start(
                engine(),
                DnsResolver::new(Default::default()),
                1,
                "G",
                Some("DIRECT"),
            )
            .await
            .unwrap();
        let duplicate = manager
            .start(
                engine(),
                DnsResolver::new(Default::default()),
                1,
                "G",
                Some("DIRECT"),
            )
            .await
            .unwrap();

        assert_eq!(duplicate.id, first.id);
        assert_eq!(manager.list(100).active_tasks.len(), 1);
        drop(permit);
    }

    #[tokio::test]
    async fn nested_requests_preserve_requested_member_and_leaf_targets() {
        let events = RuntimeEventLog::new(64);
        let manager = GroupTestTaskManager::new(events, 16, 1, 1);
        let permit = Arc::clone(&manager.active).acquire_owned().await.unwrap();
        let task = manager
            .start(
                nested_engine(),
                DnsResolver::new(Default::default()),
                1,
                "Parent",
                Some("Child"),
            )
            .await
            .unwrap();

        assert_eq!(task.requested_member.as_deref(), Some("Child"));
        assert_eq!(task.member.as_deref(), Some("DIRECT"));
        assert_eq!(task.targets, ["DIRECT"]);
        assert!(!task.task_namespace.is_empty());
        assert_eq!(task.update_sequence, 1);
        drop(permit);
    }

    #[tokio::test]
    async fn queued_tasks_can_be_cancelled_idempotently() {
        let events = RuntimeEventLog::new(64);
        let mut published = events.subscribe();
        let manager = GroupTestTaskManager::new(events, 16, 0, 1);
        let task = manager
            .start(
                engine(),
                DnsResolver::new(Default::default()),
                1,
                "G",
                Some("DIRECT"),
            )
            .await
            .unwrap();
        assert_eq!(task.status, ControlGroupTestTaskStatus::Queued);
        assert!(manager.cancel(task.id).unwrap().cancel_requested);
        assert!(manager.cancel(task.id).unwrap().cancel_requested);

        tokio::time::timeout(
            Duration::from_secs(1),
            RuntimeEventLog::next_task_event(&mut published, task.id, &["group-test.cancelled"]),
        )
        .await
        .expect("the queued task was never cancelled");
        let task = manager.get(task.id).unwrap();
        assert_eq!(task.status, ControlGroupTestTaskStatus::Cancelled);
        assert_eq!(task.completed, 0);
    }

    #[tokio::test]
    async fn stale_revision_is_rejected_before_task_is_queued() {
        let events = RuntimeEventLog::new(64);
        let manager = GroupTestTaskManager::new(events, 16, 1, 2);
        let error = manager
            .start(
                engine(),
                DnsResolver::new(Default::default()),
                1,
                "G",
                Some("DIRECT"),
            )
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("runtime changed from revision 1 to 2")
        );
        assert!(manager.list(100).tasks.is_empty());
    }

    #[test]
    fn activating_revision_requests_cancellation_for_old_active_tasks() {
        let events = RuntimeEventLog::new(64);
        let manager = GroupTestTaskManager::new(events, 16, 1, 1);
        let (cancel, receiver) = watch::channel(false);
        let task = ControlGroupTestTask {
            schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
            id: 1,
            revision: 1,
            task_namespace: manager.task_namespace.clone(),
            update_sequence: 1,
            group: "G".into(),
            member: None,
            requested_member: None,
            targets: vec!["DIRECT".into()],
            status: ControlGroupTestTaskStatus::Running,
            cancel_requested: false,
            created_at_unix_ms: 1,
            started_at_unix_ms: Some(1),
            completed_at_unix_ms: None,
            total: 1,
            completed: 0,
            result_ok: None,
            results: Vec::new(),
            error: None,
            error_code: None,
        };
        {
            let mut state = manager
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.order.push_back(task.id);
            state.tasks.insert(task.id, TaskEntry { task, cancel });
        }

        manager.activate_revision(2);

        assert!(*receiver.borrow());
        assert!(manager.get(1).unwrap().cancel_requested);
    }
}
