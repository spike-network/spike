//! Bounded asynchronous proxy-group probe tasks for web/API controllers.

use crate::runtime::dns::DnsResolver;
use crate::runtime::events::RuntimeEventLog;
use crate::runtime::group::PolicyEngine;
use crate::runtime::policy::GroupDef;
use crate::runtime::{
    CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION, ControlGroupTestResult, ControlGroupTestTask,
    ControlGroupTestTaskStatus, ControlGroupTestTasks,
};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const MAX_INFLIGHT_PROBES: usize = 4;

struct TaskEntry {
    task: ControlGroupTestTask,
    cancel: watch::Sender<bool>,
}

struct GroupTestRun {
    engine: Arc<PolicyEngine>,
    resolver: Arc<DnsResolver>,
    definition: GroupDef,
    members: Vec<String>,
    testing_all: bool,
    cancellation: watch::Receiver<bool>,
}

#[derive(Default)]
struct TaskState {
    tasks: BTreeMap<u64, TaskEntry>,
    order: VecDeque<u64>,
}

pub(crate) struct GroupTestTaskManager {
    next_id: AtomicU64,
    state: Mutex<TaskState>,
    active: Arc<Semaphore>,
    events: Arc<RuntimeEventLog>,
    max_recent: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GroupTestTaskMetricsSnapshot {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub failed: usize,
}

impl GroupTestTaskManager {
    pub(crate) fn new(
        events: Arc<RuntimeEventLog>,
        max_recent: usize,
        max_active: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(TaskState::default()),
            active: Arc::new(Semaphore::new(max_active)),
            events,
            max_recent: max_recent.max(16),
        })
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        engine: Arc<PolicyEngine>,
        resolver: Arc<DnsResolver>,
        revision: u64,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTestTask> {
        let definition = engine
            .table()
            .find_group(group)
            .cloned()
            .with_context(|| format!("unknown group `{group}`"))?;
        let (requested, configured, testing_all) = group_members(&definition, member)?;
        // Expand nested groups to leaves so parent "Test all" fills child panels.
        let members = engine.expand_probe_targets(configured);
        if members.is_empty() {
            bail!("group `{}` has no probe targets", definition.name);
        }
        // After expansion, multi-leaf runs report as full-group results (no single member).
        let member = if members.len() == 1
            && requested
                .as_ref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&members[0]))
        {
            requested
        } else if members.len() == 1 {
            Some(members[0].clone())
        } else {
            None
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (cancel, receiver) = watch::channel(false);
        let task = ControlGroupTestTask {
            schema_version: CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
            id,
            revision,
            group: definition.name.clone(),
            member,
            status: ControlGroupTestTaskStatus::Queued,
            cancel_requested: false,
            created_at_unix_ms: unix_time_ms(),
            started_at_unix_ms: None,
            completed_at_unix_ms: None,
            total: members.len(),
            completed: 0,
            result_ok: None,
            results: Vec::with_capacity(members.len()),
            error: None,
        };
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            prune_completed(&mut state, self.max_recent);
            state.order.push_back(id);
            state.tasks.insert(
                id,
                TaskEntry {
                    task: task.clone(),
                    cancel,
                },
            );
        }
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
                        members,
                        testing_all,
                        cancellation: receiver,
                    },
                )
                .await;
        });
        Ok(task)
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
            members,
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

        let mut pending = members.iter().cloned().enumerate();
        let mut probes = JoinSet::new();
        for _ in 0..MAX_INFLIGHT_PROBES {
            if let Some((index, member)) = pending.next() {
                spawn_probe(
                    &mut probes,
                    Arc::clone(&engine),
                    Arc::clone(&resolver),
                    definition.name.clone(),
                    index,
                    member,
                );
            }
        }

        let mut indexed_results = Vec::with_capacity(members.len());
        while !probes.is_empty() {
            tokio::select! {
                _ = wait_for_cancellation(&mut cancellation) => {
                    probes.abort_all();
                    while probes.join_next().await.is_some() {}
                    drop(permit);
                    self.cancelled(id);
                    return;
                }
                completed = probes.join_next() => {
                    let Some(completed) = completed else {
                        break;
                    };
                    let (index, result) = match completed {
                        Ok(Ok(result)) => result,
                        Ok(Err(error)) => {
                            probes.abort_all();
                            drop(permit);
                            self.fail(id, &format!("{error:#}"));
                            return;
                        }
                        Err(error) => {
                            probes.abort_all();
                            drop(permit);
                            self.fail(id, &format!("group probe task failed: {error}"));
                            return;
                        }
                    };
                    indexed_results.push((index, result.clone()));
                    let progress = self.update(id, |task| {
                        task.completed = task.completed.saturating_add(1);
                        task.results.push(result);
                    });
                    if let Some(progress) = progress {
                        self.events.publish("group-test.progress", &progress);
                    }
                    if let Some((index, member)) = pending.next() {
                        spawn_probe(
                            &mut probes,
                            Arc::clone(&engine),
                            Arc::clone(&resolver),
                            definition.name.clone(),
                            index,
                            member,
                        );
                    }
                }
            }
        }
        drop(permit);

        if *cancellation.borrow() {
            self.cancelled(id);
            return;
        }
        if testing_all {
            engine.finalize_group_test(&definition).await;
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

    fn update(
        &self,
        id: u64,
        update: impl FnOnce(&mut ControlGroupTestTask),
    ) -> Option<ControlGroupTestTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.tasks.get_mut(&id)?;
        update(&mut entry.task);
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
        });
        if let Some(failed) = failed {
            self.events.publish("group-test.failed", &failed);
        }
    }
}

fn group_members(
    definition: &GroupDef,
    requested: Option<&str>,
) -> Result<(Option<String>, Vec<String>, bool)> {
    if let Some(requested) = requested {
        let member = definition
            .members
            .iter()
            .chain(definition.default_member.iter())
            .find(|member| member.eq_ignore_ascii_case(requested))
            .cloned()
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
        && !members
            .iter()
            .any(|member| member.eq_ignore_ascii_case(default))
    {
        members.push(default.clone());
    }
    if members.is_empty() {
        bail!("group `{}` has no members", definition.name);
    }
    Ok((None, members, true))
}

fn spawn_probe(
    probes: &mut JoinSet<Result<(usize, ControlGroupTestResult)>>,
    engine: Arc<PolicyEngine>,
    resolver: Arc<DnsResolver>,
    group: String,
    index: usize,
    member: String,
) {
    probes.spawn(async move {
        // Probe the leaf directly — do not re-enter test_group(Some(member)),
        // which requires the name to be a *direct* member of `group`. Nested
        // expansion produces leaves that only belong to child groups.
        let definition = engine
            .table()
            .find_group(&group)
            .cloned()
            .with_context(|| format!("unknown group `{group}`"))?;
        let started = std::time::Instant::now();
        let outcome = engine
            .probe_member(&definition, &member, Some(resolver))
            .await;
        let result = match outcome {
            Ok(latency_ms) => ControlGroupTestResult {
                member,
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
            },
            // Keep the batch running: one dead leaf must not fail the whole task.
            Err(error) => ControlGroupTestResult {
                member,
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                error: Some(format!("{error:#}")),
            },
        };
        Ok((index, result))
    });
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

fn unix_time_ms() -> u64 {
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

    #[tokio::test]
    async fn queued_tasks_can_be_cancelled_idempotently() {
        let events = RuntimeEventLog::new(64);
        let manager = GroupTestTaskManager::new(events, 16, 0);
        let task = manager
            .start(
                engine(),
                DnsResolver::new(Default::default()),
                1,
                "G",
                Some("DIRECT"),
            )
            .unwrap();
        assert_eq!(task.status, ControlGroupTestTaskStatus::Queued);
        assert!(manager.cancel(task.id).unwrap().cancel_requested);
        assert!(manager.cancel(task.id).unwrap().cancel_requested);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let task = manager.get(task.id).unwrap();
            if task.status == ControlGroupTestTaskStatus::Cancelled {
                assert_eq!(task.completed, 0);
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
    }
}
