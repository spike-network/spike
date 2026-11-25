//! Window-bound login tasks. URLs never enter retained terminal summaries.

use super::{
    DraftControl, EditorControl, EditorTailscaleAuthorizationRequest,
    EditorTailscaleAuthorizationSession, EditorTailscaleAuthorizationStage,
};
use crate::runtime::{ControlPlane, ProxyEditorStorage};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

type FileSealer<T> = fn(
    &mut EditorTailscaleAuthorizationSession,
    &str,
    &str,
    &[super::EditorTailscaleCandidateFile],
) -> Result<T>;

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorTailscaleAuthorizationTaskStatus {
    Starting,
    WaitingForUser,
    Authorizing,
    Authorized,
    Saved,
    SavedCleanupRequired,
    Cancelling,
    Cancelled,
    Expired,
    Failed,
    CleanupRequired,
    Retiring,
}

/// Opaque prepared-journal receipt. No identity or configuration publication yet.
#[doc(hidden)]
pub struct EditorPreparedTailscalePublication {
    pub id: String,
}

#[doc(hidden)]
#[derive(Clone, Debug, Serialize)]
pub struct EditorTailscaleAuthorizationTask {
    pub id: String,
    pub status: EditorTailscaleAuthorizationTaskStatus,
}

/// Opaque, process-local staging token. It is not permission to publish a profile.
#[doc(hidden)]
#[derive(Clone, Debug, Serialize)]
pub struct EditorStagedTailscaleIdentity {
    pub id: String,
}

/// Only the private query path returns this non-Debug/non-Serialize view.
#[doc(hidden)]
pub struct EditorTailscaleAuthorizationTaskView {
    pub task: EditorTailscaleAuthorizationTask,
    pub auth_url: Option<reqwest::Url>,
}

struct Entry {
    owner: String,
    identity_owner: (PathBuf, String),
    task: EditorTailscaleAuthorizationTask,
    url: Option<reqwest::Url>,
    cancel: CancellationToken,
    session: Arc<tokio::sync::Mutex<EditorTailscaleAuthorizationSession>>,
    worker: Option<JoinHandle<()>>,
    preparing_candidate: bool,
    joining: bool,
    permit: Option<OwnedSemaphorePermit>,
    deadline: tokio::time::Instant,
    #[cfg(all(test, unix))]
    root: PathBuf,
}

#[derive(Default)]
struct State {
    closed: bool,
    recovering: bool,
    owners: BTreeSet<String>,
    entries: VecDeque<Entry>,
}

struct RecoveryGuard(Arc<Mutex<State>>);

#[cfg(test)]
#[test]
fn recovery_admission_excludes_authorization_owners_and_releases_on_drop() {
    let tasks = EditorTailscaleAuthorizationTasks::new(2, 32, Duration::from_secs(300));
    let owner = tasks.create_owner().unwrap();
    assert!(tasks.reserve_recovery().is_err());
    tasks.close_owner(&owner);
    let recovery = tasks.reserve_recovery().unwrap();
    assert!(tasks.create_owner().is_err());
    assert!(tasks.reserve_recovery().is_err());
    drop(recovery);
    let owner = tasks.create_owner().unwrap();
    tasks.close_owner(&owner);
    tasks.close();
    assert!(tasks.reserve_recovery().is_err());
}

impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .recovering = false;
    }
}

pub(in crate::control) struct EditorTailscaleAuthorizationTasks {
    state: Arc<Mutex<State>>,
    storage: Mutex<Option<ProxyEditorStorage>>,
    active: Arc<Semaphore>,
    max_recent: usize,
    lifetime: Duration,
}

struct CompletionGuard {
    state: Arc<Mutex<State>>,
    session: Arc<tokio::sync::Mutex<EditorTailscaleAuthorizationSession>>,
    id: String,
    completed: bool,
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Ok(session) = self.session.try_lock() {
            session.close_admission();
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state
            .entries
            .iter_mut()
            .find(|entry| entry.task.id == self.id)
        {
            entry.cancel.cancel();
            entry.url = None;
            entry.task.status = EditorTailscaleAuthorizationTaskStatus::CleanupRequired;
        }
    }
}

struct JoinGuard {
    state: Arc<Mutex<State>>,
    id: String,
    worker: Option<JoinHandle<()>>,
}

struct CandidatePreparationGuard {
    completion: CompletionGuard,
}

impl Drop for CandidatePreparationGuard {
    fn drop(&mut self) {
        let mut state = self
            .completion
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state
            .entries
            .iter_mut()
            .find(|entry| entry.task.id == self.completion.id)
        {
            entry.preparing_candidate = false;
        }
    }
}
impl Drop for JoinGuard {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state
            .entries
            .iter_mut()
            .find(|entry| entry.task.id == self.id)
        {
            entry.joining = false;
            entry.worker = self.worker.take();
        }
    }
}

impl Default for EditorTailscaleAuthorizationTasks {
    fn default() -> Self {
        Self::new(2, 32, Duration::from_secs(300))
    }
}

impl EditorTailscaleAuthorizationTasks {
    pub(super) async fn prepare_candidate_runtime(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
    ) -> Result<EditorPreparedTailscalePublication> {
        self.prepare_runtime_candidate(control.into(), owner, id, ids, None)
            .await
    }

    pub(super) async fn prepare_production_runtime(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        ensure!(intent.len() == 32, "Runtime intent ID is invalid");
        self.prepare_runtime_candidate(control.into(), owner, id, ids, Some(intent.to_owned()))
            .await
    }

    async fn prepare_runtime_candidate(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: Option<String>,
    ) -> Result<EditorPreparedTailscalePublication> {
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token]
                .iter()
                .all(|id| id.len() == 32),
            "Candidate receipt ID is invalid"
        );
        let (session, cancel, deadline) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for candidate construction"
            );
            ensure!(
                !entry.preparing_candidate,
                "Candidate construction is already in progress"
            );
            entry.preparing_candidate = true;
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let guard = CandidatePreparationGuard {
            completion: CompletionGuard {
                state: Arc::clone(&self.state),
                session: Arc::clone(&session),
                id: id.into(),
                completed: false,
            },
        };
        let ids = (preview.to_owned(), publication.to_owned(), token.to_owned());
        let worker_plane = Arc::clone(&plane);
        let worker_cancel = cancel.clone();
        // A dropped request stops waiting, not construction ownership. Retirement
        // must acquire this same session lock after the worker has acknowledged exit.
        let worker = tokio::spawn(async move {
            let mut guard = guard;
            let result = async {
                let mut session = tokio::select! {
                    biased;
                    _ = worker_cancel.cancelled() => return Err(anyhow::anyhow!("Candidate construction cancelled")),
                    _ = worker_plane.editor_stop_token().cancelled() => return Err(anyhow::anyhow!("Authorization runtime is stopping")),
                    _ = tokio::time::sleep_until(deadline) => return Err(anyhow::anyhow!("Candidate construction expired")),
                    session = session.lock() => session,
                };
                let worker_control = DraftControl::new(&worker_plane);
                session
                    .verify_authorized_until(worker_control, &worker_cancel, deadline)
                    .await?;
                session.verify_save_preview(&ids.0).await?;
                let id = if let Some(intent) = intent {
                    session.prepare_production_runtime(worker_control, &ids.0, &ids.1, &ids.2, &intent).await?
                } else {
                    session.prepare_candidate_runtime(worker_control, &ids.0, &ids.1, &ids.2).await?
                };
                session.verify_save_preview(&ids.0).await?;
                session
                    .verify_authorized_until(worker_control, &worker_cancel, deadline)
                    .await?;
                Ok(EditorPreparedTailscalePublication { id })
            }
            .await;
            guard.completion.completed = true;
            result
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(anyhow::anyhow!("Candidate construction cancelled")),
            _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Candidate construction expired")),
            result = worker => result.map_err(|_| anyhow::anyhow!("Candidate construction worker interrupted"))?,
        }
    }

    pub(super) async fn publish_registration(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
    ) -> Result<EditorPreparedTailscalePublication> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token]
                .iter()
                .all(|id| id.len() == 32),
            "Registration receipt ID is invalid"
        );
        let owned = [preview.to_owned(), publication.to_owned(), token.to_owned()];
        let state_root = plane.editor_directories().state_dir.clone();
        let id = self
            .with_prepared_session(plane, owner, id, preview, move |session| {
                session.publish_registration(&state_root, &owned[0], &owned[1], &owned[2])
            })
            .await?;
        Ok(EditorPreparedTailscalePublication { id })
    }

    pub(super) async fn exchange_registration_selection(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: &str,
    ) -> Result<String> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token, intent]
                .iter()
                .all(|id| id.len() == 32),
            "Selection exchange receipt ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            token.to_owned(),
            intent.to_owned(),
        ];
        let worker_plane = Arc::clone(&plane);
        self.with_prepared_session_checked(plane, owner, id, preview, move |session, check| {
            session.exchange_registration_selection(
                DraftControl::new(&worker_plane),
                &owned[0],
                &owned[1],
                &owned[2],
                &owned[3],
                check,
            )
        })
        .await
    }

    pub(super) async fn commit_current(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: &str,
    ) -> Result<String> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token, intent]
                .iter()
                .all(|id| id.len() == 32),
            "Activation receipt ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            token.to_owned(),
            intent.to_owned(),
        ];
        let worker_plane = Arc::clone(&plane);
        let runtime = tokio::runtime::Handle::current();
        self.with_prepared_session_operation(
            plane,
            owner,
            id,
            preview,
            false,
            move |session, check| {
                let guard = worker_plane.editor_activation_guard_blocking();
                runtime.block_on(session.commit_current(
                    DraftControl::new(&worker_plane),
                    &guard,
                    &owned[0],
                    &owned[1],
                    &owned[2],
                    &owned[3],
                    check,
                ))
            },
        )
        .await
    }

    pub(super) async fn decide_current_activation(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: &str,
    ) -> Result<String> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token, intent]
                .iter()
                .all(|id| id.len() == 32),
            "Activation receipt ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            token.to_owned(),
            intent.to_owned(),
        ];
        let worker_plane = Arc::clone(&plane);
        self.with_prepared_session_operation(
            plane,
            owner,
            id,
            preview,
            false,
            move |session, check| {
                let _guard = worker_plane.editor_activation_guard_blocking();
                session.decide_current_activation(
                    DraftControl::new(&worker_plane),
                    &owned[0],
                    &owned[1],
                    &owned[2],
                    &owned[3],
                    check,
                )
            },
        )
        .await
    }

    pub(super) async fn commit_save_only(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
        intent: &str,
    ) -> Result<String> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token, intent]
                .iter()
                .all(|id| id.len() == 32),
            "Save receipt ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            token.to_owned(),
            intent.to_owned(),
        ];
        let worker_plane = Arc::clone(&plane);
        self.with_prepared_session_operation(
            plane,
            owner,
            id,
            preview,
            false,
            move |session, check| {
                let _reload_guard = worker_plane.editor_reload_guard_blocking();
                session.commit_save_only(
                    DraftControl::new(&worker_plane),
                    &owned[0],
                    &owned[1],
                    &owned[2],
                    &owned[3],
                    check,
                )
            },
        )
        .await
    }

    pub(super) async fn prepare_runtime_commit(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str),
    ) -> Result<String> {
        let plane = control.into();
        let (preview, publication, token) = ids;
        ensure!(
            [preview, publication, token]
                .iter()
                .all(|id| id.len() == 32),
            "Runtime commit receipt ID is invalid"
        );
        let owned = [preview.to_owned(), publication.to_owned(), token.to_owned()];
        let state_root = plane.editor_directories().state_dir.clone();
        self.with_prepared_session(plane, owner, id, preview, move |session| {
            session.prepare_runtime_commit(&state_root, &owned[0], &owned[1], &owned[2])
        })
        .await
    }
    pub(super) async fn begin_file_publication(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str, &str),
    ) -> Result<String> {
        let (preview, publication, candidate, restore) = ids;
        ensure!(
            [preview, publication, candidate, restore]
                .iter()
                .all(|id| id.len() == 32),
            "Publication receipt ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            candidate.to_owned(),
            restore.to_owned(),
        ];
        self.with_prepared_session(control.into(), owner, id, preview, move |session| {
            session.begin_file_publication(&owned[0], &owned[1], &owned[2], &owned[3])
        })
        .await
    }

    pub(super) async fn seal_candidate_files(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleFileReceipt> {
        self.seal_files(
            control.into(),
            owner,
            id,
            (preview_id, publication_id, files),
            EditorTailscaleAuthorizationSession::seal_candidate_files,
        )
        .await
    }

    pub(super) async fn seal_restore_files(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleRestoreReceipt> {
        self.seal_files(
            control.into(),
            owner,
            id,
            (preview_id, publication_id, files),
            EditorTailscaleAuthorizationSession::seal_restore_files,
        )
        .await
    }

    async fn seal_files<T: Send + 'static>(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        request: (&str, &str, Vec<super::EditorTailscaleCandidateFile>),
        seal: FileSealer<T>,
    ) -> Result<T> {
        let (preview_id, publication_id, files) = request;
        ensure!(
            preview_id.len() == 32 && publication_id.len() == 32,
            "File preview or publication ID is invalid"
        );
        ensure!(
            files.len() <= 256
                && files.iter().all(
                    |file| file.path.as_os_str().as_encoded_bytes().len() <= 4096
                        && file.target.as_os_str().as_encoded_bytes().len() <= 4096
                )
                && serde_json::to_vec(&files)?.len() <= 1024 * 1024,
            "File request exceeds the input limit"
        );
        let preview = preview_id.to_owned();
        let publication = publication_id.to_owned();
        self.with_prepared_session(plane, owner, id, preview_id, move |session| {
            seal(session, &preview, &publication, &files)
        })
        .await
    }

    pub(super) async fn checkpoint_files(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        ids: (&str, &str, &str, &str),
    ) -> Result<EditorPreparedTailscalePublication> {
        let (preview, publication, candidate, restore) = ids;
        ensure!(
            [preview, publication, candidate, restore]
                .iter()
                .all(|id| id.len() == 32),
            "File checkpoint ID is invalid"
        );
        let owned = [
            preview.to_owned(),
            publication.to_owned(),
            candidate.to_owned(),
            restore.to_owned(),
        ];
        let id = self
            .with_prepared_session(control.into(), owner, id, preview, move |session| {
                session.checkpoint_files(&owned[0], &owned[1], &owned[2], &owned[3])
            })
            .await?;
        Ok(EditorPreparedTailscalePublication { id })
    }

    async fn with_prepared_session<T: Send + 'static>(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        preview_id: &str,
        operation: impl FnOnce(&mut EditorTailscaleAuthorizationSession) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.with_prepared_session_checked(plane, owner, id, preview_id, move |session, _| {
            operation(session)
        })
        .await
    }

    async fn with_prepared_session_checked<T: Send + 'static>(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        preview_id: &str,
        operation: impl FnOnce(
            &mut EditorTailscaleAuthorizationSession,
            &dyn Fn() -> Result<()>,
        ) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        self.with_prepared_session_operation(plane, owner, id, preview_id, true, operation)
            .await
    }

    async fn with_prepared_session_operation<T: Send + 'static>(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        preview_id: &str,
        verify_after: bool,
        operation: impl FnOnce(
            &mut EditorTailscaleAuthorizationSession,
            &dyn Fn() -> Result<()>,
        ) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        let (session, cancel, deadline) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for file sealing"
            );
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let verify = || async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(anyhow::anyhow!("File sealing cancelled")),
                _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("File sealing expired")),
                result = async {
                    let session = session.lock().await;
                    session.verify_authorized_until(DraftControl::new(&plane), &cancel, deadline).await?;
                    session.verify_save_preview(preview_id).await
                } => result,
            }
        };
        verify().await?;
        let worker_session = Arc::clone(&session);
        let worker_plane = Arc::clone(&plane);
        let worker_cancel = cancel.clone();
        let worker = tokio::task::spawn_blocking(move || {
            let mut session = worker_session.blocking_lock();
            let check = || {
                ensure!(
                    !worker_cancel.is_cancelled()
                        && !worker_plane.editor_stop_token().is_cancelled()
                        && tokio::time::Instant::now() < deadline,
                    "File sealing expired or cancelled"
                );
                Ok(())
            };
            check()?;
            operation(&mut session, &check)
        });
        let receipt = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(anyhow::anyhow!("File sealing cancelled")),
            _ = plane.editor_stop_token().cancelled() => return Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => return Err(anyhow::anyhow!("File sealing expired")),
            result = worker => result.map_err(|_| anyhow::anyhow!("File sealing worker interrupted"))??,
        };
        if verify_after {
            verify().await?;
        }
        Ok(receipt)
    }

    pub(super) async fn prepare_publication(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        preview_id: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.prepare_publication_with_copy_checkpoint(control.into(), owner, id, preview_id, None)
            .await
    }

    async fn prepare_publication_with_copy_checkpoint(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        preview_id: &str,
        copy_checkpoint: Option<super::EditorTailscaleCopyCreationCheckpoint>,
    ) -> Result<EditorPreparedTailscalePublication> {
        let (session, cancel, deadline) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for publication"
            );
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let verify = || async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(anyhow::anyhow!("Identity publication cancelled")),
                _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Identity publication expired")),
                result = async {
                    let session = session.lock().await;
                    session.verify_authorized_until(DraftControl::new(&plane), &cancel, deadline).await?;
                    session.verify_save_preview(preview_id).await
                } => result,
            }
        };
        verify().await?;
        if let Some(checkpoint) = copy_checkpoint {
            ensure!(
                checkpoint.preview_id() == preview_id,
                "Copy creation checkpoint preview changed"
            );
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(anyhow::anyhow!("Identity publication cancelled")),
                _ = plane.editor_stop_token().cancelled() => return Err(anyhow::anyhow!("Authorization runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => return Err(anyhow::anyhow!("Identity publication expired")),
                result = async {
                    let mut session = session.lock().await;
                    session.verify_authorized_until(DraftControl::new(&plane), &cancel, deadline).await?;
                    session.bind_copy_creation_checkpoint(checkpoint).await
                } => result?,
            }
        }
        let worker_session = Arc::clone(&session);
        let worker_plane = Arc::clone(&plane);
        let worker_cancel = cancel.clone();
        let preview = preview_id.to_owned();
        let worker = tokio::task::spawn_blocking(move || {
            let mut session = worker_session.blocking_lock();
            ensure!(
                !worker_cancel.is_cancelled()
                    && !worker_plane.editor_stop_token().is_cancelled()
                    && tokio::time::Instant::now() < deadline,
                "Identity publication expired or cancelled"
            );
            session.prepare_publication(&worker_plane.editor_directories().state_dir, &preview)
        });
        let prepared = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(anyhow::anyhow!("Identity publication cancelled")),
            _ = plane.editor_stop_token().cancelled() => return Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => return Err(anyhow::anyhow!("Identity publication expired")),
            result = worker => result.map_err(|_| anyhow::anyhow!("Identity publication worker interrupted"))??,
        };
        verify().await?;
        Ok(EditorPreparedTailscalePublication { id: prepared })
    }

    pub(super) async fn prepare_save_preview(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleSavePreview> {
        let plane = control.into();
        ensure!(
            serde_json::to_vec(&(&node, &keystore))?.len() <= 4 * 1024 * 1024,
            "Identity save draft exceeds the input limit"
        );
        let (session, cancel, deadline) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for save preview"
            );
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let operation = async {
            let mut session = session.lock().await;
            let draft_control = DraftControl::new(&plane);
            session
                .verify_authorized_until(draft_control, &cancel, deadline)
                .await?;
            let preview = session
                .prepare_save_preview(node, keystore.as_ref(), acknowledge_shared_references)
                .await?;
            session
                .verify_authorized_until(draft_control, &cancel, deadline)
                .await?;
            Ok(preview)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(anyhow::anyhow!("Identity save preview cancelled")),
            _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Identity save preview expired")),
            result = operation => result,
        }
    }

    async fn prepare_copy_save_preview(
        &self,
        plane: Arc<ControlPlane>,
        owner: &str,
        id: &str,
        node: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleCopySavePreview> {
        ensure!(
            serde_json::to_vec(&(&node, &keystore))?.len() <= 4 * 1024 * 1024,
            "Identity save draft exceeds the input limit"
        );
        let (session, cancel, deadline) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for save preview"
            );
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let operation = async {
            let mut session = session.lock().await;
            let draft_control = DraftControl::new(&plane);
            session
                .verify_authorized_until(draft_control, &cancel, deadline)
                .await?;
            let preview = session
                .prepare_copy_save_preview(node, keystore.as_ref(), acknowledge_shared_references)
                .await?;
            session
                .verify_authorized_until(draft_control, &cancel, deadline)
                .await?;
            Ok(preview)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(anyhow::anyhow!("Identity save preview cancelled")),
            _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Identity save preview expired")),
            result = operation => result,
        }
    }

    pub(super) fn create_owner(&self) -> Result<String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            !state.closed && !state.recovering && state.owners.len() < 32,
            "Editor authorization owner limit reached or runtime is stopping"
        );
        let owner = format!("{:032x}", rand::random::<u128>());
        state.owners.insert(owner.clone());
        Ok(owner)
    }

    pub(super) fn reserve_recovery(&self) -> Result<impl Send + 'static> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            !state.closed
                && !state.recovering
                && state.owners.is_empty()
                && state.entries.iter().all(|entry| entry.permit.is_none()
                    && !entry.joining
                    && entry.worker.as_ref().is_none_or(JoinHandle::is_finished)),
            "Editor authorization resources are still in use"
        );
        state.recovering = true;
        Ok(RecoveryGuard(Arc::clone(&self.state)))
    }

    pub(super) fn close_owner(&self, owner: &str) -> Vec<EditorTailscaleAuthorizationTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.owners.remove(owner);
        state
            .entries
            .iter_mut()
            .filter(|entry| entry.owner == owner)
            .map(|entry| {
                entry.url = None;
                if entry.permit.is_some() {
                    entry.cancel.cancel();
                    if !matches!(
                        entry.task.status,
                        EditorTailscaleAuthorizationTaskStatus::CleanupRequired
                            | EditorTailscaleAuthorizationTaskStatus::SavedCleanupRequired
                    ) {
                        entry.task.status = EditorTailscaleAuthorizationTaskStatus::Cancelling;
                    }
                }
                entry.task.clone()
            })
            .collect()
    }
    pub(super) fn new(active: usize, recent: usize, lifetime: Duration) -> Self {
        Self {
            state: Default::default(),
            storage: Default::default(),
            active: Arc::new(Semaphore::new(active.max(1))),
            max_recent: recent.max(active).max(1),
            lifetime: lifetime.min(Duration::from_secs(300)),
        }
    }

    pub(super) fn start(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        request: EditorTailscaleAuthorizationRequest,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        let plane = control.into();
        let deadline = tokio::time::Instant::now() + self.lifetime;
        ensure!(
            valid_owner(&request.owner),
            "Invalid editor authorization owner"
        );
        ensure!(
            request.path.as_os_str().as_encoded_bytes().len() <= 4096
                && request.source_path.as_os_str().as_encoded_bytes().len() <= 4096
                && request
                    .expected_binding
                    .as_ref()
                    .is_none_or(|binding| binding.len() <= 1024),
            "Editor authorization source exceeds its limit"
        );
        ensure!(
            serde_json::to_vec(&request.definition)?.len() <= 64 * 1024,
            "Editor authorization definition exceeds its limit"
        );
        ensure!(
            serde_json::to_vec(&(&request.named_tunnel_draft, &request.keystore_draft))?.len()
                <= 4 * 1024 * 1024,
            "Editor authorization dependencies exceed their limit"
        );
        if let Some(keystore) = &request.keystore_draft {
            keystore.validate_input()?;
        }
        ensure!(
            request
                .definition
                .protocol
                .eq_ignore_ascii_case("tailscale"),
            "Authorization requires a Tailscale draft"
        );
        let section = crate::profile::proxy_editor_presentation(&request.definition)
            .and_then(|presentation| presentation.effective_section_name)
            .context("Authorization tunnel reference is missing")?;
        let identity_owner = (
            request
                .path
                .canonicalize()
                .map_err(|_| anyhow::anyhow!("Authorization configuration is unavailable"))?,
            section,
        );
        let executor =
            tokio::runtime::Handle::try_current().context("Authorization executor unavailable")?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            !state.closed && !plane.editor_stop_token().is_cancelled(),
            "Editor authorization is stopping"
        );
        ensure!(
            !state
                .entries
                .iter()
                .any(|entry| entry.permit.is_some() && entry.identity_owner == identity_owner),
            "An authorization already owns this configuration tunnel"
        );
        ensure!(
            state.owners.contains(&request.owner),
            "Editor authorization owner is closed or unknown"
        );
        let permit = Arc::clone(&self.active)
            .try_acquire_owned()
            .context("Editor authorization concurrency limit reached")?;
        while state.entries.len() >= self.max_recent {
            let retired = state
                .entries
                .iter()
                .position(|entry| {
                    entry.permit.is_none()
                        && !entry.joining
                        && entry.worker.as_ref().is_none_or(JoinHandle::is_finished)
                })
                .context("Authorization records still own unfinished resources")?;
            state.entries.remove(retired);
        }
        let storage = {
            let mut namespace = self
                .storage
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if namespace.is_none() {
                *namespace = Some(ProxyEditorStorage::create_temporary(
                    plane.editor_directories(),
                )?);
            }
            ProxyEditorStorage::create_child(
                namespace.as_ref().expect("owned namespace").lease()?,
                plane.editor_directories(),
            )?
        };
        #[cfg(all(test, unix))]
        let root = storage
            .lease()?
            .directories()
            .state_dir
            .parent()
            .expect("private root")
            .to_path_buf();
        let session = Arc::new(tokio::sync::Mutex::new(
            EditorTailscaleAuthorizationSession::unprepared(storage),
        ));
        let task = EditorTailscaleAuthorizationTask {
            id: format!("{:032x}", rand::random::<u128>()),
            status: EditorTailscaleAuthorizationTaskStatus::Starting,
        };
        let id = task.id.clone();
        let cancel = CancellationToken::new();
        state.entries.push_back(Entry {
            owner: request.owner.clone(),
            identity_owner,
            task: task.clone(),
            url: None,
            cancel: cancel.clone(),
            session: Arc::clone(&session),
            worker: None,
            preparing_candidate: false,
            joining: false,
            permit: Some(permit),
            deadline,
            #[cfg(all(test, unix))]
            root,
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
            let session_owner = Arc::clone(&session);
            let mut session = session.lock().await;
            let draft_control = DraftControl::new(&plane);
            let preparation = session
                .prepare_from_source_until(draft_control, request, &cancel, deadline)
                .await;
            let outcome = match preparation {
                Ok(()) => {
                    session
                        .authorize_until(&plane, &cancel, deadline, |progress| {
                            let mut state =
                                shared.lock().unwrap_or_else(|error| error.into_inner());
                            let closed = state.closed;
                            let entry = state
                                .entries
                                .iter_mut()
                                .find(|entry| entry.task.id == id)
                                .expect("owned authorization");
                            if progress.stage == EditorTailscaleAuthorizationStage::Retiring {
                                entry.url = None;
                                entry.task.status =
                                    EditorTailscaleAuthorizationTaskStatus::Retiring;
                                return Ok(());
                            }
                            ensure!(
                                !cancel.is_cancelled()
                                    && !plane.editor_stop_token().is_cancelled()
                                    && !closed,
                                "Authorization cancelled"
                            );
                            entry.task.status = match progress.stage {
                                EditorTailscaleAuthorizationStage::Starting => {
                                    EditorTailscaleAuthorizationTaskStatus::Starting
                                }
                                EditorTailscaleAuthorizationStage::WaitingForUser => {
                                    EditorTailscaleAuthorizationTaskStatus::WaitingForUser
                                }
                                EditorTailscaleAuthorizationStage::Authorizing => {
                                    EditorTailscaleAuthorizationTaskStatus::Authorizing
                                }
                                EditorTailscaleAuthorizationStage::Retiring => {
                                    unreachable!("retirement handled above")
                                }
                            };
                            entry.url = if entry.task.status
                                == EditorTailscaleAuthorizationTaskStatus::WaitingForUser
                            {
                                progress.auth_url
                            } else {
                                None
                            };
                            Ok(())
                        })
                        .await
                }
                Err(error) => Err(error),
            };
            let authorized = outcome.is_ok() && session.is_authorized();
            drop(session);
            if authorized {
                {
                    let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
                    let entry = state
                        .entries
                        .iter_mut()
                        .find(|entry| entry.task.id == id)
                        .expect("owned authorization");
                    entry.url = None;
                    if !cancel.is_cancelled() && !plane.editor_stop_token().is_cancelled() {
                        entry.task.status = EditorTailscaleAuthorizationTaskStatus::Authorized;
                    }
                }
                // An unpublished identity continues to own admission and its
                // configuration tunnel. It cannot outlive the original deadline.
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = plane.editor_stop_token().cancelled() => break,
                        _ = tokio::time::sleep_until(deadline) => break,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {
                            let verification = async {
                                let session = session_owner.lock().await;
                                session.verify_authorized_until(DraftControl::new(&plane), &cancel, deadline).await
                            };
                            let verified = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => false,
                                _ = plane.editor_stop_token().cancelled() => false,
                                _ = tokio::time::sleep_until(deadline) => false,
                                result = verification => result.is_ok(),
                            };
                            if !verified {
                                break;
                            }
                        }
                    }
                }
            }
            {
                let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
                let entry = state
                    .entries
                    .iter_mut()
                    .find(|entry| entry.task.id == id)
                    .expect("owned authorization");
                entry.url = None;
                entry.task.status = EditorTailscaleAuthorizationTaskStatus::Retiring;
            }
            let mut session = session_owner.lock().await;
            let saved = session.is_saved();
            let cleaned = session.discard().await.is_ok() && session.is_cleaned();
            drop(session);
            let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.task.id == id)
                .expect("owned authorization");
            entry.url = None;
            entry.task.status = if saved && cleaned {
                EditorTailscaleAuthorizationTaskStatus::Saved
            } else if saved {
                EditorTailscaleAuthorizationTaskStatus::SavedCleanupRequired
            } else if !cleaned {
                EditorTailscaleAuthorizationTaskStatus::CleanupRequired
            } else if cancel.is_cancelled() || plane.editor_stop_token().is_cancelled() {
                EditorTailscaleAuthorizationTaskStatus::Cancelled
            } else if tokio::time::Instant::now() >= deadline {
                EditorTailscaleAuthorizationTaskStatus::Expired
            } else {
                EditorTailscaleAuthorizationTaskStatus::Failed
            };
            if cleaned {
                entry.permit.take();
            }
            guard.completed = true;
        });
        state.entries.back_mut().expect("new authorization").worker = Some(worker);
        Ok(task)
    }

    pub(super) async fn stage_identity(
        &self,
        control: impl Into<Arc<ControlPlane>>,
        owner: &str,
        id: &str,
    ) -> Result<EditorStagedTailscaleIdentity> {
        let plane = control.into();
        let (session, cancel, deadline) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                !state.closed && state.owners.contains(owner),
                "Authorization owner is closed"
            );
            let entry = state
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                entry.task.status == EditorTailscaleAuthorizationTaskStatus::Authorized
                    && entry.permit.is_some(),
                "Authorization is not ready for staging"
            );
            (
                Arc::clone(&entry.session),
                entry.cancel.clone(),
                entry.deadline,
            )
        };
        let verify = || async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(anyhow::anyhow!("Authorization staging cancelled")),
                _ = plane.editor_stop_token().cancelled() => Err(anyhow::anyhow!("Authorization runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Authorization staging expired")),
                result = async {
                    session.lock().await.verify_authorized_until(DraftControl::new(&plane), &cancel, deadline).await
                } => result,
            }
        };
        verify().await?;
        let staging_session = Arc::clone(&session);
        let staging_plane = Arc::clone(&plane);
        let staging_cancel = cancel.clone();
        // The blocking worker retains the same session owner. Dropping this
        // request cannot detach its file from cancellation and cleanup ownership.
        let worker = tokio::task::spawn_blocking(move || {
            let mut session = staging_session.blocking_lock();
            ensure!(
                !staging_cancel.is_cancelled()
                    && !staging_plane.editor_stop_token().is_cancelled()
                    && tokio::time::Instant::now() < deadline,
                "Authorization staging expired or cancelled"
            );
            session.stage_identity(&staging_plane.editor_directories().state_dir)
        });
        let staged = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(anyhow::anyhow!("Authorization staging cancelled")),
            _ = plane.editor_stop_token().cancelled() => return Err(anyhow::anyhow!("Authorization runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => return Err(anyhow::anyhow!("Authorization staging expired")),
            result = worker => result.map_err(|_| anyhow::anyhow!("Authorization staging worker interrupted"))??,
        };
        verify().await?;
        Ok(EditorStagedTailscaleIdentity { id: staged })
    }

    pub(super) fn get(
        &self,
        owner: &str,
        id: &str,
    ) -> Option<EditorTailscaleAuthorizationTaskView> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .iter()
            .find(|entry| entry.owner == owner && entry.task.id == id)?;
        Some(EditorTailscaleAuthorizationTaskView {
            task: entry.task.clone(),
            auth_url: if state.owners.contains(owner)
                && entry.task.status == EditorTailscaleAuthorizationTaskStatus::WaitingForUser
            {
                entry.url.clone()
            } else {
                None
            },
        })
    }

    pub(super) fn cancel(&self, owner: &str, id: &str) -> Option<EditorTailscaleAuthorizationTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .iter_mut()
            .find(|entry| entry.owner == owner && entry.task.id == id)?;
        if entry.permit.is_some()
            && !matches!(
                entry.task.status,
                EditorTailscaleAuthorizationTaskStatus::CleanupRequired
                    | EditorTailscaleAuthorizationTaskStatus::SavedCleanupRequired
            )
        {
            entry.cancel.cancel();
            entry.url = None;
            entry.task.status = EditorTailscaleAuthorizationTaskStatus::Cancelling;
        }
        Some(entry.task.clone())
    }

    pub(super) async fn retry_cleanup(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        let session = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .iter_mut()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .context("Unknown authorization")?;
            ensure!(
                matches!(
                    entry.task.status,
                    EditorTailscaleAuthorizationTaskStatus::CleanupRequired
                        | EditorTailscaleAuthorizationTaskStatus::SavedCleanupRequired
                ),
                "Authorization does not require cleanup"
            );
            ensure!(
                !entry.joining && entry.worker.as_ref().is_none_or(JoinHandle::is_finished),
                "Authorization worker is still running"
            );
            entry.task.status = EditorTailscaleAuthorizationTaskStatus::Retiring;
            Arc::clone(&entry.session)
        };
        let mut guard = CompletionGuard {
            state: Arc::clone(&self.state),
            session: Arc::clone(&session),
            id: id.into(),
            completed: false,
        };
        let mut session = session.lock().await;
        let saved = session.is_saved();
        let cleaned = session.discard().await.is_ok();
        drop(session);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .iter_mut()
            .find(|entry| entry.task.id == id)
            .expect("retained cleanup owner");
        entry.task.status = if cleaned {
            entry.permit.take();
            if saved {
                EditorTailscaleAuthorizationTaskStatus::Saved
            } else {
                EditorTailscaleAuthorizationTaskStatus::Failed
            }
        } else if saved {
            EditorTailscaleAuthorizationTaskStatus::SavedCleanupRequired
        } else {
            EditorTailscaleAuthorizationTaskStatus::CleanupRequired
        };
        entry.url = None;
        guard.completed = true;
        Ok(entry.task.clone())
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.owners.clear();
        for entry in &mut state.entries {
            entry.cancel.cancel();
            entry.url = None;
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
                        JoinGuard {
                            state: Arc::clone(&self.state),
                            id: entry.task.id.clone(),
                            worker: Some(worker),
                        }
                    })
                })
            };
            let Some(mut pending) = pending else {
                break;
            };
            tokio::time::timeout_at(deadline, pending.worker.as_mut().expect("owned worker"))
                .await
                .context("Authorization workers have not acknowledged shutdown")?
                .ok();
            pending.worker.take();
        }
        {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            ensure!(
                state
                    .entries
                    .iter()
                    .all(|entry| !entry.joining && entry.permit.is_none()),
                "Authorization cleanup is still required"
            );
        }
        let mut storage = self
            .storage
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(namespace) = storage.as_mut() {
            namespace.cleanup()?;
        }
        storage.take();
        Ok(())
    }

    #[cfg(all(test, unix))]
    pub(super) fn available_permits(&self) -> usize {
        self.active.available_permits()
    }

    #[cfg(all(test, unix))]
    pub(super) fn session_owner(
        &self,
        owner: &str,
        id: &str,
    ) -> Arc<tokio::sync::Mutex<EditorTailscaleAuthorizationSession>> {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap()
                .entries
                .iter()
                .find(|entry| entry.owner == owner && entry.task.id == id)
                .unwrap()
                .session,
        )
    }

    #[cfg(all(test, unix))]
    pub(super) fn abort_worker(&self, id: &str) {
        let state = self.state.lock().unwrap();
        state
            .entries
            .iter()
            .find(|entry| entry.task.id == id)
            .unwrap()
            .worker
            .as_ref()
            .unwrap()
            .abort();
    }

    #[cfg(all(test, unix))]
    pub(super) fn storage_root(&self, id: &str) -> PathBuf {
        self.state
            .lock()
            .unwrap()
            .entries
            .iter()
            .find(|entry| entry.task.id == id)
            .unwrap()
            .root
            .clone()
    }
}

fn valid_owner(owner: &str) -> bool {
    owner.len() == 32 && owner.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl Drop for EditorTailscaleAuthorizationTasks {
    fn drop(&mut self) {
        self.close();
    }
}

impl EditorControl {
    /// Commits the current profile's identity and uniquely owned runtime graph.
    /// Once decided, the original worker retains ownership if the caller leaves.
    #[doc(hidden)]
    pub async fn commit_editor_tailscale_current_save(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .commit_current(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Records a current-profile decision only. Retains candidate admission and
    /// artifacts for the final activation/recovery handoff; does not report saved.
    #[doc(hidden)]
    pub async fn decide_editor_tailscale_current_activation(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .decide_current_activation(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }
    /// Commits only an inactive profile's saved identity, never selecting it.
    #[doc(hidden)]
    pub async fn commit_editor_tailscale_inactive_save(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .commit_save_only(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }
    /// Reversible record exchange only; the new identity remains non-runnable.
    #[doc(hidden)]
    pub async fn exchange_editor_tailscale_registration_selection(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .exchange_registration_selection(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Constructs a retained production-backed graph without activating it.
    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_production_runtime(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_production_runtime(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Durable preparation only, not permission to switch registry or runtime.
    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_runtime_commit(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_runtime_commit(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_candidate_runtime(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_candidate_runtime(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn publish_editor_tailscale_registration(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .publish_registration(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }
    #[doc(hidden)]
    pub async fn begin_editor_tailscale_file_publication(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .begin_file_publication(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, candidate_id, restore_id),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn checkpoint_editor_tailscale_publication_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .checkpoint_files(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, candidate_id, restore_id),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn seal_editor_tailscale_restore_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleRestoreReceipt> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .seal_restore_files(
                Arc::clone(&self.plane),
                owner,
                id,
                preview_id,
                publication_id,
                files,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn seal_editor_tailscale_candidate_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleFileReceipt> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .seal_candidate_files(
                Arc::clone(&self.plane),
                owner,
                id,
                preview_id,
                publication_id,
                files,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_publication(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_publication(Arc::clone(&self.plane), owner, id, preview_id)
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_publication(
        &self,
        owner: &str,
        id: &str,
        checkpoint: super::EditorTailscaleCopyCreationCheckpoint,
    ) -> Result<EditorPreparedTailscalePublication> {
        let preview = checkpoint.preview_id().to_owned();
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_publication_with_copy_checkpoint(
                Arc::clone(&self.plane),
                owner,
                id,
                &preview,
                Some(checkpoint),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn checkpoint_editor_tailscale_copy_publication_files(
        &self,
        owner: &str,
        id: &str,
        publication: &str,
        receipt: super::EditorTailscaleCopyFileReceipt,
    ) -> Result<EditorPreparedTailscalePublication> {
        ensure!(publication.len() == 32, "File checkpoint ID is invalid");
        let preview = receipt.preview_id().to_owned();
        let publication = publication.to_owned();
        let id = self
            .plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                &preview,
                move |session| session.checkpoint_copy_files(&publication, receipt),
            )
            .await?;
        Ok(EditorPreparedTailscalePublication { id })
    }

    #[doc(hidden)]
    pub async fn begin_editor_tailscale_copy_file_publication(
        &self,
        owner: &str,
        id: &str,
        preview: &str,
        publication: &str,
        receipt: &str,
    ) -> Result<String> {
        ensure!(
            [preview, publication, receipt]
                .iter()
                .all(|id| id.len() == 32),
            "Copy publication ID is invalid"
        );
        let ids = [
            preview.to_owned(),
            publication.to_owned(),
            receipt.to_owned(),
        ];
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                preview,
                move |session| session.begin_copy_file_publication(&ids[0], &ids[1], &ids[2]),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_save_preview(
        &self,
        owner: &str,
        id: &str,
        node: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleCopySavePreview> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_copy_save_preview(
                Arc::clone(&self.plane),
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_files(
        &self,
        owner: &str,
        id: &str,
        preview: &str,
        files: (
            Vec<super::EditorTailscaleCandidateFile>,
            Vec<super::EditorTailscaleCandidateFile>,
            Vec<super::EditorTailscaleCandidateFile>,
        ),
    ) -> Result<(String, String)> {
        ensure!(preview.len() == 32, "Copy preview ID is invalid");
        ensure!(
            files.0.len() <= 256
                && files.1.len() <= 256
                && files.2.len() <= 256
                && files
                    .0
                    .iter()
                    .chain(&files.1)
                    .chain(&files.2)
                    .all(
                        |file| file.path.as_os_str().as_encoded_bytes().len() <= 4096
                            && file.target.as_os_str().as_encoded_bytes().len() <= 4096
                    )
                && serde_json::to_vec(&files.0)?.len() <= 1024 * 1024
                && serde_json::to_vec(&files.1)?.len() <= 1024 * 1024
                && serde_json::to_vec(&files.2)?.len() <= 1024 * 1024,
            "File request exceeds the input limit"
        );
        let state_root = self.plane.editor_directories().state_dir.clone();
        let owned_preview = preview.to_owned();
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                preview,
                move |session| {
                    tokio::runtime::Handle::current().block_on(session.prepare_copy_files(
                        &state_root,
                        &owned_preview,
                        (&files.0, &files.1, &files.2),
                    ))
                },
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_save_preview(
        &self,
        owner: &str,
        id: &str,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleSavePreview> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_save_preview(
                Arc::clone(&self.plane),
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn stage_editor_tailscale_identity(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<EditorStagedTailscaleIdentity> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .stage_identity(Arc::clone(&self.plane), owner, id)
            .await
    }

    #[doc(hidden)]
    pub fn create_editor_tailscale_authorization_owner(&self) -> Result<String> {
        ensure!(
            !self.plane.editor_stop_token().is_cancelled(),
            "Editor authorization is stopping"
        );
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .create_owner()
    }
    #[doc(hidden)]
    pub fn close_editor_tailscale_authorization_owner(
        &self,
        owner: &str,
    ) -> Vec<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .close_owner(owner)
    }
    #[doc(hidden)]
    pub fn start_editor_tailscale_authorization(
        &self,
        request: EditorTailscaleAuthorizationRequest,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .start(Arc::clone(&self.plane), request)
    }
    #[doc(hidden)]
    pub fn editor_tailscale_authorization(
        &self,
        owner: &str,
        id: &str,
    ) -> Option<EditorTailscaleAuthorizationTaskView> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .get(owner, id)
    }
    #[doc(hidden)]
    pub fn cancel_editor_tailscale_authorization(
        &self,
        owner: &str,
        id: &str,
    ) -> Option<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .cancel(owner, id)
    }
    #[doc(hidden)]
    pub async fn retry_editor_tailscale_authorization_cleanup(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .retry_cleanup(owner, id)
            .await
    }
}

impl crate::runtime::control::extensions::ControlExtension for EditorTailscaleAuthorizationTasks {
    fn shutdown_rank(&self) -> u8 {
        1
    }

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
