//! Bounded native-editor tasks with retained cleanup authority.

use super::{
    EditorControl, EditorDraftTestSession, EditorDraftTestSource, EditorProtocolProbeResult,
};
use crate::profile::ProxyDefinition;
use crate::runtime::{ControlPlane, ProxyEditorStorage};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The definition remains private to the worker and is never stored in a view.
#[doc(hidden)]
pub struct EditorDraftTestRequest {
    pub path: PathBuf,
    pub expected_binding: Option<String>,
    pub expected_revision: u64,
    pub definition: ProxyDefinition,
    pub named_tunnel_draft: Option<crate::named_tunnel::sources::EditorNamedTunnelDraft>,
    pub keystore_draft: Option<crate::section::preview::EditorKeystoreDraft>,
    pub timeout: Duration,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorDraftTestTaskStatus {
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
    CleanupRequired,
    Retiring,
}

#[doc(hidden)]
#[derive(Debug, Clone, Serialize)]
pub struct EditorDraftTestTask {
    pub id: String,
    pub status: EditorDraftTestTaskStatus,
    pub result: Option<EditorProtocolProbeResult>,
    pub error: Option<String>,
}

struct Entry {
    view: EditorDraftTestTask,
    cancel: CancellationToken,
    session: Arc<tokio::sync::Mutex<EditorDraftTestSession>>,
    worker: Option<JoinHandle<()>>,
    joining: bool,
    permit: Option<OwnedSemaphorePermit>,
}

#[derive(Default)]
struct State {
    closed: bool,
    entries: VecDeque<Entry>,
}

pub(in crate::control) struct EditorDraftTestTasks {
    state: Arc<Mutex<State>>,
    temporary_storage: Mutex<Option<ProxyEditorStorage>>,
    active: Arc<Semaphore>,
    max_recent: usize,
}

/// A dropped/panicked worker or interrupted cleanup never releases admission.
struct CompletionGuard {
    state: Arc<Mutex<State>>,
    session: Arc<tokio::sync::Mutex<EditorDraftTestSession>>,
    id: String,
    completed: bool,
}

struct WorkerJoinGuard {
    state: Arc<Mutex<State>>,
    id: String,
    worker: Option<JoinHandle<()>>,
}

impl Drop for WorkerJoinGuard {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state
            .entries
            .iter_mut()
            .find(|entry| entry.view.id == self.id)
        {
            entry.joining = false;
            entry.worker = self.worker.take();
        }
    }
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if !self.completed {
            // Only the worker or a cleanup retry can lock this private owner;
            // their async guards are dropped before this completion guard.
            if let Ok(session) = self.session.try_lock() {
                session.close_admission();
            }
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(entry) = state
                .entries
                .iter_mut()
                .find(|entry| entry.view.id == self.id)
            {
                entry.cancel.cancel();
                entry.view.status = EditorDraftTestTaskStatus::CleanupRequired;
                entry.view.result = None;
                entry.view.error = Some("Editor test interrupted; cleanup is required".into());
            }
        }
    }
}

impl Default for EditorDraftTestTasks {
    fn default() -> Self {
        Self::new(2, 32)
    }
}

impl EditorDraftTestTasks {
    pub(super) fn new(max_active: usize, max_recent: usize) -> Self {
        Self {
            state: Default::default(),
            temporary_storage: Default::default(),
            active: Arc::new(Semaphore::new(max_active.max(1))),
            max_recent: max_recent.max(max_active).max(1),
        }
    }

    pub(super) fn start(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        parent: &Path,
        request: EditorDraftTestRequest,
    ) -> Result<EditorDraftTestTask> {
        let plane = control.into();
        let directories = plane.editor_directories().clone();
        self.start_with_storage(plane, request, || {
            ProxyEditorStorage::create(parent, &directories)
        })
    }

    fn start_in_temporary_storage(
        &self,
        plane: Arc<ControlPlane>,
        request: EditorDraftTestRequest,
    ) -> Result<EditorDraftTestTask> {
        let directories = plane.editor_directories().clone();
        self.start_with_storage(plane, request, || {
            let mut storage = self
                .temporary_storage
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if storage.is_none() {
                *storage = Some(ProxyEditorStorage::create_temporary(&directories)?);
            }
            let lease = storage.as_ref().expect("owned editor namespace").lease()?;
            ProxyEditorStorage::create_child(lease, &directories)
        })
    }

    fn start_with_storage(
        &self,
        plane: Arc<ControlPlane>,
        request: EditorDraftTestRequest,
        create_storage: impl FnOnce() -> Result<ProxyEditorStorage>,
    ) -> Result<EditorDraftTestTask> {
        ensure!(
            !request.timeout.is_zero() && request.timeout <= Duration::from_secs(60),
            "Editor test timeout must be in (0, 60s]"
        );
        let deadline = tokio::time::Instant::now() + request.timeout;
        ensure!(
            request.path.as_os_str().as_encoded_bytes().len() <= 4096
                && request
                    .expected_binding
                    .as_ref()
                    .is_none_or(|binding| binding.len() <= 1024),
            "Editor test source identity exceeds its limit"
        );
        // Validate a bounded request before retaining credentials in a task.
        ensure!(
            serde_json::to_vec(&request.definition)?.len() <= 64 * 1024,
            "Editor test definition exceeds 64 KiB"
        );
        ensure!(
            serde_json::to_vec(&(&request.named_tunnel_draft, &request.keystore_draft))?.len()
                <= 4 * 1024 * 1024,
            "Editor dependency draft exceeds 4 MiB"
        );
        if let Some(draft) = &request.keystore_draft {
            draft.validate_input()?;
        }
        let executor =
            tokio::runtime::Handle::try_current().context("Editor test executor unavailable")?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            !state.closed && !plane.editor_stop_token().is_cancelled(),
            "Editor tests are stopping"
        );
        let permit = Arc::clone(&self.active)
            .try_acquire_owned()
            .context("Editor test concurrency limit reached")?;
        while state.entries.len() >= self.max_recent {
            let retired = state
                .entries
                .iter()
                .position(|entry| {
                    entry.permit.is_none()
                        && !entry.joining
                        && entry.worker.as_ref().is_none_or(JoinHandle::is_finished)
                })
                .context("Editor test records still own unfinished resources")?;
            state.entries.remove(retired);
        }
        let storage = create_storage()?;
        let session = Arc::new(tokio::sync::Mutex::new(EditorDraftTestSession::unprepared(
            storage,
        )));
        let cancel = CancellationToken::new();
        let view = EditorDraftTestTask {
            id: format!("{:032x}", rand::random::<u128>()),
            status: EditorDraftTestTaskStatus::Running,
            result: None,
            error: None,
        };
        let id = view.id.clone();
        state.entries.push_back(Entry {
            view: view.clone(),
            cancel: cancel.clone(),
            session: Arc::clone(&session),
            worker: None,
            joining: false,
            permit: Some(permit),
        });
        let shared = Arc::clone(&self.state);
        let guard = CompletionGuard {
            state: Arc::clone(&shared),
            session: Arc::clone(&session),
            id: id.clone(),
            completed: false,
        };
        let worker = executor.spawn(async move {
            let mut guard = guard;
            let mut session = session.lock().await;
            let outcome = session
                .test_protocol_from_source_until(
                    &plane,
                    EditorDraftTestSource {
                        path: &request.path,
                        expected_binding: request.expected_binding.as_deref(),
                        expected_revision: request.expected_revision,
                    },
                    &request.definition,
                    super::EditorDraftDependencies {
                        named_tunnel: request.named_tunnel_draft,
                        keystore: request.keystore_draft,
                    },
                    deadline,
                    &cancel,
                )
                .await;
            let cleaned = session.is_cleaned();
            drop(session);
            // Cancellation wins publication even if it arrives after cleanup.
            let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.view.id == id)
                .expect("registered editor task");
            if !cleaned {
                entry.view.status = EditorDraftTestTaskStatus::CleanupRequired;
                entry.view.error = Some("Editor test cleanup is required".into());
            } else {
                entry.permit.take();
                if cancel.is_cancelled() || plane.editor_stop_token().is_cancelled() {
                    entry.view.status = EditorDraftTestTaskStatus::Cancelled;
                } else {
                    match outcome {
                        Ok(result) => {
                            entry.view.status = EditorDraftTestTaskStatus::Succeeded;
                            entry.view.result = Some(result);
                        }
                        Err(_) => {
                            entry.view.status = EditorDraftTestTaskStatus::Failed;
                            entry.view.error =
                                Some("Editor draft test failed; check the draft and retry".into());
                        }
                    }
                }
            }
            guard.completed = true;
        });
        state.entries.back_mut().expect("new editor task").worker = Some(worker);
        Ok(view)
    }

    pub(super) fn get(&self, id: &str) -> Option<EditorDraftTestTask> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .iter()
            .find(|entry| entry.view.id == id)
            .map(|entry| entry.view.clone())
    }

    pub(super) fn cancel(&self, id: &str) -> Option<EditorDraftTestTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.entries.iter_mut().find(|entry| entry.view.id == id)?;
        if entry.view.status == EditorDraftTestTaskStatus::Running {
            entry.cancel.cancel();
            entry.view.status = EditorDraftTestTaskStatus::Cancelling;
        }
        Some(entry.view.clone())
    }

    pub(super) async fn retry_cleanup(&self, id: &str) -> Result<EditorDraftTestTask> {
        let session = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.view.id == id)
                .context("Unknown editor test")?;
            ensure!(
                entry.view.status == EditorDraftTestTaskStatus::CleanupRequired,
                "Editor test does not require cleanup"
            );
            ensure!(
                !entry.joining && entry.worker.as_ref().is_none_or(JoinHandle::is_finished),
                "Editor test worker is still running"
            );
            entry.view.status = EditorDraftTestTaskStatus::Retiring;
            Arc::clone(&entry.session)
        };
        let mut guard = CompletionGuard {
            state: Arc::clone(&self.state),
            session: Arc::clone(&session),
            id: id.to_string(),
            completed: false,
        };
        let result = session.lock().await.retire(Duration::from_secs(5)).await;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .iter_mut()
            .find(|entry| entry.view.id == id)
            .expect("retained editor cleanup");
        if result.is_ok() {
            entry.permit.take();
            entry.view.status = EditorDraftTestTaskStatus::Failed;
            entry.view.error = Some("Editor test cleanup completed; run a new test".into());
        } else {
            entry.view.status = EditorDraftTestTaskStatus::CleanupRequired;
            entry.view.error = Some("Editor test cleanup is required".into());
        }
        guard.completed = true;
        Ok(entry.view.clone())
    }

    fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        for entry in &state.entries {
            entry.cancel.cancel();
        }
    }

    pub(super) async fn shutdown(&self, timeout: Duration) -> Result<()> {
        self.close();
        let deadline = tokio::time::Instant::now() + timeout.min(Duration::from_secs(10));
        loop {
            let pending = {
                let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                state.entries.iter_mut().find_map(|entry| {
                    entry.worker.take().map(|worker| {
                        entry.joining = true;
                        WorkerJoinGuard {
                            state: Arc::clone(&self.state),
                            id: entry.view.id.clone(),
                            worker: Some(worker),
                        }
                    })
                })
            };
            let Some(mut pending) = pending else {
                break;
            };
            if tokio::time::timeout_at(
                deadline,
                pending.worker.as_mut().expect("owned editor worker"),
            )
            .await
            .is_err()
            {
                anyhow::bail!("Editor test workers have not acknowledged shutdown");
            }
            pending.worker.take();
        }
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            state
                .entries
                .iter()
                .all(|entry| !entry.joining && entry.permit.is_none()),
            "Editor test cleanup is still required"
        );
        drop(state);
        let mut storage = self
            .temporary_storage
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(namespace) = storage.as_mut() {
            namespace.cleanup()?;
        }
        storage.take();
        Ok(())
    }

    #[cfg(all(test, unix))]
    pub(super) fn temporary_storage_root(&self) -> Option<PathBuf> {
        let storage = self.temporary_storage.lock().unwrap();
        storage.as_ref().map(|namespace| {
            namespace
                .lease()
                .unwrap()
                .directories()
                .runtime_dir
                .parent()
                .unwrap()
                .to_path_buf()
        })
    }

    #[cfg(all(test, unix))]
    pub(super) async fn storage_lease(&self, id: &str) -> crate::runtime::ProxyEditorStorageLease {
        let session = {
            let state = self.state.lock().unwrap();
            Arc::clone(
                &state
                    .entries
                    .iter()
                    .find(|entry| entry.view.id == id)
                    .unwrap()
                    .session,
            )
        };
        session.lock().await.storage_lease().unwrap()
    }

    #[cfg(all(test, unix))]
    pub(super) fn abort_worker(&self, id: &str) {
        let state = self.state.lock().unwrap();
        state
            .entries
            .iter()
            .find(|entry| entry.view.id == id)
            .unwrap()
            .worker
            .as_ref()
            .unwrap()
            .abort();
    }
}

impl Drop for EditorDraftTestTasks {
    fn drop(&mut self) {
        self.close();
    }
}

impl EditorControl {
    #[doc(hidden)]
    pub fn start_editor_protocol_test_in_temporary_storage(
        &self,
        request: EditorDraftTestRequest,
    ) -> Result<EditorDraftTestTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorDraftTestTasks>()
            .start_in_temporary_storage(Arc::clone(&self.plane), request)
    }

    #[doc(hidden)]
    pub fn start_editor_protocol_test(
        &self,
        parent: &Path,
        request: EditorDraftTestRequest,
    ) -> Result<EditorDraftTestTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorDraftTestTasks>()
            .start(Arc::clone(&self.plane), parent, request)
    }

    #[doc(hidden)]
    pub fn editor_protocol_test(&self, id: &str) -> Option<EditorDraftTestTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorDraftTestTasks>()
            .get(id)
    }

    #[doc(hidden)]
    pub fn cancel_editor_protocol_test(&self, id: &str) -> Option<EditorDraftTestTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorDraftTestTasks>()
            .cancel(id)
    }

    #[doc(hidden)]
    pub async fn retry_editor_test_cleanup(&self, id: &str) -> Result<EditorDraftTestTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorDraftTestTasks>()
            .retry_cleanup(id)
            .await
    }
}

impl crate::runtime::control::extensions::ControlExtension for EditorDraftTestTasks {
    fn close(&self) {
        Self::close(self);
    }

    fn shutdown(
        &self,
        timeout: Duration,
    ) -> crate::runtime::control::extensions::ShutdownFuture<'_> {
        Box::pin(Self::shutdown(self, timeout))
    }
}
