//! Shared per-resource downloads and a single cache activation queue.
use super::*;
use crate::runtime::{
    ControlProviderRefreshItem as Item, ControlProviderRefreshItemStatus as ItemStatus,
    ControlProviderRefreshRequest as Request, ControlProviderRefreshState as Phase,
    ControlProviderRefreshTask as Task, ControlProviderRefreshTaskStatus as TaskStatus,
};
use tokio::sync::{Semaphore, watch};

const MAX_QUEUED_RESOURCES: usize = 4096;

#[derive(Clone)]
enum Outcome {
    Live(crate::runtime::ControlReload),
    Failed(String),
    Removed,
}

struct Job {
    provider: ExternalProvider,
    phase: StdMutex<Phase>,
    result: watch::Sender<Option<Outcome>>,
}

impl Job {
    async fn wait(&self) -> Outcome {
        let mut receiver = self.result.subscribe();
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result;
            }
            if receiver.changed().await.is_err() {
                return Outcome::Removed;
            }
        }
    }
    fn item(&self, joined: bool) -> Item {
        let (status, error) = match self.result.borrow().as_ref() {
            Some(Outcome::Live(_)) => (ItemStatus::Succeeded, None),
            Some(Outcome::Failed(error)) => (ItemStatus::Failed, Some(error.clone())),
            Some(Outcome::Removed) => (ItemStatus::Skipped, None),
            None if *self.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Queued => {
                (ItemStatus::Pending, None)
            }
            None => (ItemStatus::Running, None),
        };
        Item {
            provider_id: self.provider.id.clone(),
            status,
            error_code: error
                .as_deref()
                .and_then(crate::runtime::user_error::status_message_code),
            error,
            joined,
        }
    }
}

#[derive(Default)]
struct EngineState {
    jobs: BTreeMap<String, Arc<Job>>,
    requests: BTreeMap<u64, Vec<(Arc<Job>, bool)>>,
    reloads: BTreeMap<u64, crate::runtime::ControlReload>,
    ready: Vec<(Arc<Job>, FetchedProvider)>,
    activating: bool,
}

pub(in crate::runtime::control) struct RefreshEngine {
    inner: StdMutex<EngineState>,
    permits: Arc<Semaphore>,
    completed: tokio::sync::Notify,
}

impl Default for RefreshEngine {
    fn default() -> Self {
        Self {
            inner: Default::default(),
            permits: Arc::new(Semaphore::new(PROVIDER_REFRESH_CONCURRENCY)),
            completed: Default::default(),
        }
    }
}

impl ControlPlane {
    pub(crate) fn start_provider_refresh_task(
        self: &Arc<Self>,
        id: Option<String>,
    ) -> std::result::Result<Task, ProviderRefreshRequestError> {
        self.start_provider_refresh_request(Request { id, ids: None })
    }

    pub fn start_embedded_provider_refresh_task(
        self: &Arc<Self>,
        id: Option<String>,
    ) -> Result<Task> {
        self.start_provider_refresh_task(id)
            .map_err(anyhow::Error::new)
    }

    pub fn start_embedded_provider_refresh_request(
        self: &Arc<Self>,
        request: Request,
    ) -> Result<Task> {
        self.start_provider_refresh_request(request)
            .map_err(anyhow::Error::new)
    }

    pub(crate) fn start_provider_refresh_request(
        self: &Arc<Self>,
        request: Request,
    ) -> std::result::Result<Task, ProviderRefreshRequestError> {
        self.submit_provider_request(request, false, true)
    }

    /// Re-downloads the remote rule sets, scripts and Map Local files an
    /// installed module references, so installing a module again from its URL also renews
    /// its resources. Resources fetched while the install activated (at or
    /// after `installed_at`) are skipped. Runs in the background: a failed
    /// download is reported on the resource and never undoes the install.
    pub(super) fn refresh_module_resources(self: &Arc<Self>, module: &str, installed_at: u64) {
        let ids: Vec<_> = self
            .external_provider_inventory(&self.current())
            .into_iter()
            .filter(|provider| {
                provider.source_kind == "remote"
                    && matches!(
                        provider.type_name.as_str(),
                        "ruleset" | "script" | "map-local"
                    )
                    && provider
                        .references
                        .iter()
                        .any(|reference| reference.from_module.as_deref() == Some(module))
                    && provider
                        .last_updated_unix
                        .is_none_or(|updated| updated < installed_at)
            })
            .map(|provider| provider.id)
            .collect();
        if ids.is_empty() {
            return;
        }
        if let Err(error) = self.start_provider_refresh_request(Request {
            id: None,
            ids: Some(ids),
        }) {
            tracing::warn!(module, error = %error, "module resource refresh was not started");
        }
    }

    fn submit_provider_request(
        self: &Arc<Self>,
        request: Request,
        remote_only: bool,
        record_metrics: bool,
    ) -> std::result::Result<Task, ProviderRefreshRequestError> {
        if request.id.is_some() && request.ids.is_some()
            || request.ids.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(ProviderRefreshRequestError::Failed(anyhow::anyhow!(
                "specify id, a nonempty ids list, or neither"
            )));
        }
        let inventory = self.external_provider_inventory(&self.current());
        if inventory.is_empty() {
            return Err(ProviderRefreshRequestError::Disabled);
        }
        let ids = request
            .ids
            .clone()
            .or_else(|| request.id.clone().map(|id| vec![id]));
        if ids
            .as_ref()
            .is_some_and(|ids| ids.iter().any(|id| !inventory.iter().any(|p| &p.id == id)))
        {
            return Err(ProviderRefreshRequestError::NotFound);
        }
        let providers: Vec<_> = inventory
            .into_iter()
            .filter(|p| {
                (!remote_only || p.source_kind == "remote")
                    && ids.as_ref().is_none_or(|ids| ids.contains(&p.id))
            })
            .collect();
        let id = self
            .provider_refresh_task_ids
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let mut engine = self
            .provider_refresh_engine
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        engine.jobs.retain(|_, job| job.result.borrow().is_none());
        let new_jobs = providers
            .iter()
            .filter(|provider| !engine.jobs.contains_key(&provider.id))
            .count();
        if engine.jobs.len().saturating_add(new_jobs) > MAX_QUEUED_RESOURCES {
            return Err(ProviderRefreshRequestError::Failed(anyhow::anyhow!(
                "resource refresh queue limit exceeded"
            )));
        }
        let mut tasks = self
            .provider_refresh_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while tasks.len() >= MAX_PROVIDER_REFRESH_TASKS {
            let oldest = tasks
                .iter()
                .find(|(_, task)| task.status != TaskStatus::Running)
                .map(|(id, _)| *id);
            let Some(oldest) = oldest else {
                return Err(ProviderRefreshRequestError::Failed(anyhow::anyhow!(
                    "resource refresh task limit exceeded"
                )));
            };
            tasks.remove(&oldest);
            engine.reloads.remove(&oldest);
        }
        let mut started = Vec::new();
        let mut jobs = Vec::new();
        for provider in providers {
            if let Some(job) = engine.jobs.get(&provider.id) {
                jobs.push((Arc::clone(job), true));
            } else {
                let (result, _) = watch::channel(None);
                let job = Arc::new(Job {
                    provider,
                    phase: StdMutex::new(Phase::Queued),
                    result,
                });
                self.provider_items.phase(&job.provider.id, Phase::Queued);
                engine
                    .jobs
                    .insert(job.provider.id.clone(), Arc::clone(&job));
                jobs.push((Arc::clone(&job), false));
                started.push(job);
            }
        }
        let task = Task {
            schema_version: crate::runtime::CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,
            id,
            task_namespace: self.events.namespace().into(),
            status: TaskStatus::Running,
            provider_id: request.id,
            started_at_unix_ms: unix_time_millis(),
            completed_at_unix_ms: None,
            revision: None,
            error: None,
            error_code: None,
            error_args: Default::default(),
            provider_results: jobs.iter().map(|(job, joined)| job.item(*joined)).collect(),
        };
        tasks.insert(id, task.clone());
        engine.requests.insert(id, jobs.clone());
        drop(tasks);
        drop(engine);
        if record_metrics {
            self.provider_refresh_state.begin_attempt();
        }
        self.events.publish("provider.refresh-requested", serde_json::json!({"task_id":id, "ids":task.provider_results.iter().map(|p| &p.provider_id).collect::<Vec<_>>(), "joined_ids":task.provider_results.iter().filter(|p| p.joined).map(|p| &p.provider_id).collect::<Vec<_>>() }));
        for job in started {
            let plane = Arc::clone(self);
            tokio::spawn(async move {
                plane.download_provider_job(job).await;
            });
        }
        let plane = Arc::clone(self);
        tokio::spawn(async move {
            futures_util::future::join_all(jobs.iter().map(|(job, _)| job.wait())).await;
            let results: Vec<_> = jobs.iter().map(|(job, joined)| job.item(*joined)).collect();
            let failures = results
                .iter()
                .filter(|p| p.status != ItemStatus::Succeeded)
                .count();
            if record_metrics {
                if failures == 0 {
                    plane.provider_refresh_state.record_success();
                } else {
                    plane.provider_refresh_state.record_failure();
                }
                plane.provider_refresh_notify.notify_one();
            }
            let reload = jobs
                .iter()
                .filter_map(|(job, _)| match job.result.borrow().as_ref() {
                    Some(Outcome::Live(reload)) => Some(reload.clone()),
                    _ => None,
                })
                .max_by_key(|reload| reload.revision);
            let revision = reload.as_ref().map(|reload| reload.revision);
            let mut engine = plane
                .provider_refresh_engine
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(reload) = reload {
                engine.reloads.insert(id, reload);
            }
            let completed = plane
                .provider_refresh_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&id)
                .map(|task| {
                    task.status = if failures == 0 {
                        TaskStatus::Succeeded
                    } else {
                        TaskStatus::Failed
                    };
                    let incomplete = (failures > 0).then(|| {
                        crate::runtime::user_error::UserError::new(
                            &crate::runtime::user_error::codes::PROVIDER_REFRESH_INCOMPLETE,
                        )
                        .arg("count", failures)
                    });
                    task.error = incomplete.as_ref().map(ToString::to_string);
                    task.error_code = incomplete.as_ref().map(|error| error.code().to_owned());
                    task.error_args = incomplete
                        .map(|error| error.detail().args)
                        .unwrap_or_default();
                    task.completed_at_unix_ms = Some(unix_time_millis());
                    task.revision = revision;
                    task.provider_results = results;
                    task.clone()
                });
            engine.requests.remove(&id);
            drop(engine);
            plane.provider_refresh_engine.completed.notify_waiters();
            if let Some(task) = completed {
                plane
                    .events
                    .publish("provider.refresh-task-completed", &task);
            }
        });
        Ok(task)
    }

    pub fn provider_refresh_task(&self, id: u64) -> Option<Task> {
        let mut task = self
            .provider_refresh_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()?;
        if task.status == TaskStatus::Running
            && let Some(jobs) = self
                .provider_refresh_engine
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .requests
                .get(&id)
        {
            task.provider_results = jobs.iter().map(|(job, joined)| job.item(*joined)).collect();
        }
        Some(task)
    }

    fn provider_job_phase(&self, job: &Job, phase: Phase) {
        *job.phase.lock().unwrap_or_else(|e| e.into_inner()) = phase;
        self.provider_items.phase(&job.provider.id, phase);
    }

    fn provider_job_current(&self, job: &Job) -> bool {
        self.external_provider_inventory(&self.current())
            .iter()
            .any(|p| p.id == job.provider.id && p.source == job.provider.source)
    }

    fn complete_provider_job(&self, job: &Job, result: Outcome) {
        let result = if self.provider_job_current(job) {
            result
        } else {
            Outcome::Removed
        };
        match &result {
            Outcome::Live(_) => {
                self.touch_provider_cache(&job.provider);
                self.provider_items.finish(&job.provider.id, None);
            }
            Outcome::Failed(error) => {
                self.provider_items
                    .finish(&job.provider.id, Some(error.clone()));
                self.events.publish(
                    "provider.refresh-failed",
                    serde_json::json!({"ids":[job.provider.id], "error":error}),
                );
            }
            Outcome::Removed => self.provider_items.remove(&job.provider.id),
        }
        job.result.send_replace(Some(result));
    }

    async fn download_provider_job(self: Arc<Self>, job: Arc<Job>) {
        // Hold the permit through activation to bound downloaded content waiting
        // behind a rebuild as well as the number of concurrent downloads.
        let _permit = Arc::clone(&self.provider_refresh_engine.permits)
            .acquire_owned()
            .await
            .expect("refresh semaphore remains open");
        self.provider_job_phase(&job, Phase::Downloading);
        match self.fetch_external_provider(&job.provider).await {
            Err(error) => self.complete_provider_job(
                &job,
                Outcome::Failed(
                    crate::runtime::provider::refresh::bounded_provider_refresh_item_error(
                        format!("{error:#}"),
                    ),
                ),
            ),
            Ok(fetched) => {
                self.provider_job_phase(&job, Phase::Activating);
                let start = {
                    let mut engine = self
                        .provider_refresh_engine
                        .inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    engine.ready.push((Arc::clone(&job), fetched));
                    let start = !engine.activating;
                    engine.activating = true;
                    start
                };
                if start {
                    let plane = Arc::clone(&self);
                    tokio::spawn(async move {
                        plane.activate_provider_jobs().await;
                    });
                }
                job.wait().await;
            }
        }
    }

    async fn activate_provider_jobs(self: Arc<Self>) {
        loop {
            // Let downloads completing in the same turn join this rebuild.
            tokio::task::yield_now().await;
            let _reload = self.reload_lock.lock().await;
            let batch = {
                let mut engine = self
                    .provider_refresh_engine
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if engine.ready.is_empty() {
                    engine.activating = false;
                    return;
                }
                std::mem::take(&mut engine.ready)
            };
            let mut live = Vec::new();
            for (job, fetched) in batch {
                if self.provider_job_current(&job) {
                    live.push((job, fetched));
                } else {
                    self.complete_provider_job(&job, Outcome::Removed);
                }
            }
            if live.is_empty() {
                continue;
            }
            let fetched: Vec<_> = live.iter().map(|(_, fetched)| fetched.clone()).collect();
            match self.activate_downloaded_providers(&fetched).await {
                Ok(reload) => {
                    let ids: Vec<_> = live
                        .iter()
                        .map(|(job, _)| job.provider.id.clone())
                        .collect();
                    for (job, _) in live {
                        self.complete_provider_job(&job, Outcome::Live(reload.clone()));
                    }
                    self.events.publish(
                        "provider.refresh-succeeded",
                        serde_json::json!({"ids":ids, "revision":reload.revision}),
                    );
                }
                Err(error) if live.len() == 1 => self.complete_provider_job(
                    &live[0].0,
                    Outcome::Failed(
                        crate::runtime::provider::refresh::bounded_provider_refresh_item_error(
                            format!("{error:#}"),
                        ),
                    ),
                ),
                Err(_) => {
                    for (job, fetched) in live {
                        let outcome = match self
                            .activate_downloaded_providers(std::slice::from_ref(&fetched))
                            .await
                        {
                            Ok(reload) => Outcome::Live(reload),
                            Err(error) => Outcome::Failed(
                                crate::runtime::provider::refresh::bounded_provider_refresh_item_error(
                                    format!("{error:#}"),
                                ),
                            ),
                        };
                        self.complete_provider_job(&job, outcome.clone());
                        if let Outcome::Live(reload) = outcome {
                            self.events.publish(
                                "provider.refresh-succeeded",
                                serde_json::json!({"ids":[job.provider.id], "revision":reload.revision}),
                            );
                        }
                    }
                }
            }
        }
    }

    async fn activate_downloaded_providers(
        &self,
        fetched: &[FetchedProvider],
    ) -> Result<crate::runtime::ControlReload> {
        let mut databases = Vec::new();
        let result = async {
            let generation = Arc::new(
                crate::runtime::provider::cache_generation::CacheGeneration::begin(
                    &self.directories.cache_dir,
                )
                .await?,
            );
            Self::stage_fetched_providers(fetched, &generation).await?;
            for fetched in fetched {
                let Some(bytes) = &fetched.database else {
                    continue;
                };
                let path = match fetched
                    .provider
                    .geodata_database()
                    .expect("database payload has a database kind")
                {
                    crate::runtime::ControlGeodataDatabase::Country => {
                        crate::runtime::geoip::db_path(&self.directories.cache_dir)
                    }
                    crate::runtime::ControlGeodataDatabase::Asn => {
                        crate::runtime::geoip::asn_db_path(&self.directories.cache_dir)
                    }
                };
                let previous = match std::fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                crate::runtime::provider::remote_cache::write_cache_atomic(&path, bytes)?;
                databases.push((path, previous));
            }
            self.reload_snapshot_with_cache_generation_locked(
                true,
                false,
                true,
                ReloadCacheTarget {
                    profile_path: self.active_profile_path(),
                    targeted_provider_refresh: true,
                },
                None,
                generation,
            )
            .await
        }
        .await;
        if let Err(error) = result {
            return Err(restore_geodata_after_activation_failure(error, databases));
        }
        result
    }

    async fn await_provider_task(&self, id: u64) -> Result<Task> {
        loop {
            let notified = self.provider_refresh_engine.completed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let task = self
                .provider_refresh_task(id)
                .context("refresh task expired before its outcome was collected")?;
            if task.status != TaskStatus::Running {
                return Ok(task);
            }
            notified.await;
        }
    }

    test_support_fn! {
        pub(in crate::runtime::control) async fn force_refresh_providers_request_with_progress(
            self: &Arc<Self>,
            id: Option<&str>,
            progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
            remote_only: bool,
        ) -> std::result::Result<
            crate::runtime::ControlProviderRefreshResult,
            ProviderRefreshRequestError,
        > {
            self.force_refresh_provider_request(
                Request {
                    id: id.map(str::to_owned),
                    ids: None,
                },
                progress,
                remote_only,
            )
            .await
        }
    }

    pub(crate) async fn force_refresh_provider_request(
        self: &Arc<Self>,
        request: Request,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
        remote_only: bool,
    ) -> std::result::Result<
        crate::runtime::ControlProviderRefreshResult,
        ProviderRefreshRequestError,
    > {
        let single_id = request.id.clone();
        let task = self.submit_provider_request(request, remote_only, true)?;
        self.collect_provider_request(task.id, single_id, progress)
            .await
    }

    async fn collect_provider_request(
        &self,
        task_id: u64,
        single_id: Option<String>,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
    ) -> std::result::Result<
        crate::runtime::ControlProviderRefreshResult,
        ProviderRefreshRequestError,
    > {
        let task = self
            .await_provider_task(task_id)
            .await
            .map_err(ProviderRefreshRequestError::Failed)?;
        if let Some(progress) = progress {
            for item in &task.provider_results {
                progress(item.clone());
            }
        }
        if let Some(error) = task.error {
            let error = if single_id.is_some() {
                task.provider_results
                    .first()
                    .and_then(|item| item.error.clone())
                    .unwrap_or(error)
            } else {
                let failures: Vec<_> = task
                    .provider_results
                    .iter()
                    .filter(|item| item.status != ItemStatus::Succeeded)
                    .map(|item| {
                        format!(
                            "{}: {}",
                            item.provider_id,
                            item.error
                                .as_deref()
                                .unwrap_or("Resource changed before activation.")
                        )
                    })
                    .collect();
                format!(
                    "failed to refresh {} external resource(s): {}",
                    failures.len(),
                    failures.join("; ")
                )
                .chars()
                .take(8192)
                .collect()
            };
            return Err(ProviderRefreshRequestError::Failed(anyhow::anyhow!(error)));
        }
        Ok(crate::runtime::ControlProviderRefreshResult {
            schema_version: crate::runtime::CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION,
            ok: true,
            reload: self.provider_task_reload(task.id).ok_or_else(|| {
                ProviderRefreshRequestError::Failed(anyhow::anyhow!(
                    "provider refresh produced no activation"
                ))
            })?,
            provider_refresh: self.provider_refresh_status(),
            refreshed_id: single_id,
            providers: self.list_providers().providers,
        })
    }

    fn provider_task_reload(&self, id: u64) -> Option<crate::runtime::ControlReload> {
        self.provider_refresh_engine
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reloads
            .get(&id)
            .cloned()
    }

    test_support_fn! {
        pub(in crate::runtime::control) async fn refresh_due_providers(
            self: &Arc<Self>,
        ) -> Result<DueProviderRefresh> {
            let snap = self.current();
            let inventory = self.external_provider_inventory(&snap);
            let mut due = crate::runtime::provider::refresh::due_external_providers(
                inventory
                    .iter()
                    .filter(|p| p.geodata_database().is_none())
                    .cloned()
                    .collect(),
            );
            let geodata = Self::geodata_sources(&snap, &self.directories.cache_dir);
            due.extend(inventory.into_iter().filter(|p| {
                p.geodata_database().is_some_and(|kind| {
                    geodata
                        .iter()
                        .any(|(db, _, remaining)| *db == kind && remaining.is_zero())
                })
            }));
            if due.is_empty() {
                return Ok(DueProviderRefresh {
                    reload: None,
                    failures: Vec::new(),
                });
            }
            let task = self.submit_provider_request(
                Request {
                    id: None,
                    ids: Some(due.into_iter().map(|p| p.id).collect()),
                },
                false,
                false,
            )?;
            let task = self.await_provider_task(task.id).await?;
            let failures: Vec<String> = task
                .provider_results
                .iter()
                .filter(|item| item.status != ItemStatus::Succeeded)
                .map(|item| {
                    format!(
                        "{}: {}",
                        item.provider_id,
                        item.error
                            .clone()
                            .unwrap_or_else(|| {
                                "External resource changed before activation.".into()
                            })
                    )
                })
                .collect();
            let reload = self.provider_task_reload(task.id);
            if reload.is_none() && !failures.is_empty() {
                anyhow::bail!(
                    "failed to refresh {} external resource(s): {}",
                    failures.len(),
                    failures.join("; ")
                );
            }
            Ok(DueProviderRefresh { reload, failures })
        }
    }

    pub async fn update_geodata(
        self: &Arc<Self>,
        database: crate::runtime::ControlGeodataDatabase,
    ) -> Result<crate::runtime::ControlReload> {
        self.update_geodata_if_profile_matches(database, None).await
    }

    pub async fn update_geodata_if_profile_matches(
        self: &Arc<Self>,
        database: crate::runtime::ControlGeodataDatabase,
        expected: Option<&Path>,
    ) -> Result<crate::runtime::ControlReload> {
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        let provider = self
            .external_provider_inventory(&self.current())
            .into_iter()
            .find(|p| p.geodata_database() == Some(database))
            .context("database update source is not configured")?;
        self.events.publish(
            "geodata.update-requested",
            serde_json::json!({"database":database}),
        );
        let result = async {
            let task = self.submit_provider_request(
                Request {
                    id: Some(provider.id.clone()),
                    ids: None,
                },
                false,
                false,
            )?;
            self.collect_provider_request(task.id, Some(provider.id), None)
                .await
                .map(|result| result.reload)
        }
        .await;
        match &result {
            Ok(reload) => self.events.publish(
                "geodata.update-succeeded",
                serde_json::json!({"database":database,"revision":reload.revision}),
            ),
            Err(error) => self.events.publish(
                "geodata.update-failed",
                serde_json::json!({"database":database,"error":error.to_string()}),
            ),
        };
        result.map_err(anyhow::Error::new)
    }
}

fn restore_geodata_after_activation_failure(
    mut error: anyhow::Error,
    databases: Vec<(std::path::PathBuf, Option<Vec<u8>>)>,
) -> anyhow::Error {
    for (path, previous) in databases.into_iter().rev() {
        let restore = match previous {
            Some(bytes) => {
                crate::runtime::provider::remote_cache::write_cache_atomic(&path, &bytes)
                    .context("restore geodata after failed activation")
            }
            None => std::fs::remove_file(&path)
                .context("remove unpublished geodata after failed activation"),
        };
        if let Err(restore) = restore {
            error = error.context(format!("{restore:#}"));
        }
    }
    error
}

#[cfg(test)]
mod tests {
    #[test]
    fn geodata_restore_failure_retains_activation_error() {
        let missing = std::env::temp_dir().join(format!(
            "mock-unpublished-geodata-{:032x}",
            rand::random::<u128>()
        ));
        let error = super::restore_geodata_after_activation_failure(
            anyhow::anyhow!("mock activation failed"),
            vec![(missing, None)],
        );
        assert!(format!("{error:#}").contains("remove unpublished geodata"));
        assert_eq!(error.root_cause().to_string(), "mock activation failed");
    }
}
