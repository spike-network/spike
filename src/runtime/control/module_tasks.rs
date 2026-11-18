use super::{ControlPlane, unix_time_millis};
use futures_util::FutureExt;
use sha2::{Digest, Sha256};
use spike_control_types::{
    ControlModuleUpdateRequest, ControlModuleUpdateStatus, ControlModuleUpdateTask,
    ControlModuleUpdateTasks,
};
use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

const MAX_TASKS: usize = 32;

struct Record {
    task: ControlModuleUpdateTask,
    digest: [u8; 32],
}

#[derive(Default)]
pub(super) struct ModuleUpdates {
    pub(super) gate: Arc<AsyncMutex<()>>,
    records: Mutex<VecDeque<Record>>,
}

pub(super) enum StartError {
    Invalid,
    Namespace,
    Identity,
    Busy,
}

impl ModuleUpdates {
    fn start(
        &self,
        namespace: &str,
        request: &ControlModuleUpdateRequest,
    ) -> Result<(ControlModuleUpdateTask, Option<OwnedMutexGuard<()>>), StartError> {
        if request.id.is_empty()
            || request.id.len() > 64
            || !request
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !request.changes.is_object()
        {
            return Err(StartError::Invalid);
        }
        if request.task_namespace != namespace {
            return Err(StartError::Namespace);
        }
        let digest: [u8; 32] =
            Sha256::digest(serde_json::to_vec(&request.changes).map_err(|_| StartError::Invalid)?)
                .into();
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(record) = records.iter().find(|record| record.task.id == request.id) {
            return if record.digest == digest {
                Ok((record.task.clone(), None))
            } else {
                Err(StartError::Identity)
            };
        }
        let guard = Arc::clone(&self.gate)
            .try_lock_owned()
            .map_err(|_| StartError::Busy)?;
        let task = ControlModuleUpdateTask {
            schema_version: 1,
            id: request.id.clone(),
            task_namespace: namespace.to_owned(),
            status: ControlModuleUpdateStatus::Running,
            started_at_unix_ms: unix_time_millis(),
            completed_at_unix_ms: None,
            error: None,
            error_code: None,
        };
        while records.len() >= MAX_TASKS {
            records.pop_front();
        }
        records.push_back(Record {
            task: task.clone(),
            digest,
        });
        Ok((task, Some(guard)))
    }

    fn finish(&self, id: &str, error: Option<String>, error_code: Option<String>) {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(record) = records.iter_mut().find(|record| record.task.id == id) {
            record.task.status = if error.is_some() {
                ControlModuleUpdateStatus::Failed
            } else {
                ControlModuleUpdateStatus::Succeeded
            };
            record.task.completed_at_unix_ms = Some(unix_time_millis());
            record.task.error = error;
            record.task.error_code = error_code;
        }
    }

    fn list(&self, namespace: &str) -> ControlModuleUpdateTasks {
        let records = self
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ControlModuleUpdateTasks {
            schema_version: 1,
            task_namespace: namespace.to_owned(),
            tasks: records.iter().map(|record| record.task.clone()).collect(),
        }
    }
}

impl ControlPlane {
    pub fn module_update_tasks(&self) -> ControlModuleUpdateTasks {
        self.module_updates.list(self.events.namespace())
    }

    pub fn start_embedded_module_update(
        self: &Arc<Self>,
        request: ControlModuleUpdateRequest,
    ) -> anyhow::Result<ControlModuleUpdateTask> {
        self.start_module_update(request).map_err(|error| {
            anyhow::anyhow!(match error {
                StartError::Invalid => "invalid module operation ID or changes",
                StartError::Namespace => "module task namespace changed; request not accepted",
                StartError::Identity => "module operation ID already belongs to different changes",
                StartError::Busy => "module update busy; request not accepted",
            })
        })
    }

    pub(super) fn start_module_update(
        self: &Arc<Self>,
        request: ControlModuleUpdateRequest,
    ) -> Result<ControlModuleUpdateTask, StartError> {
        let (task, guard) = self
            .module_updates
            .start(self.events.namespace(), &request)?;
        let Some(guard) = guard else { return Ok(task) };
        let plane = Arc::clone(self);
        let profile = self.active_profile_path();
        tokio::spawn(async move {
            let _guard = guard;
            let result = AssertUnwindSafe(plane.update_modules(&request.changes, Some(&profile)))
                .catch_unwind()
                .await;
            // The code names the failure category without parser/profile/URL
            // details, so it is safe to keep alongside the generic text.
            let error_code = match &result {
                Ok(Ok(value)) => value
                    .get("code")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                Ok(Err(error)) => crate::runtime::user_error::status_error_code(error),
                Err(_) => None,
            };
            let error = match result {
                Ok(Ok(value)) if value.get("error").is_none() => None,
                // Do not retain parser/profile/URL details in an operation journal.
                Ok(_) => Some(
                    "Module update failed; inspect current module and runtime state".to_owned(),
                ),
                Err(_) => Some(
                    "Module update was interrupted by an internal error; inspect current state"
                        .to_owned(),
                ),
            };
            plane.module_updates.finish(&request.id, error, error_code);
        });
        Ok(task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: &str) -> ControlModuleUpdateRequest {
        ControlModuleUpdateRequest {
            id: id.into(),
            task_namespace: "mock-runtime".into(),
            changes: serde_json::json!({ "example": true }),
        }
    }

    #[test]
    fn competing_admissions_do_not_create_more_than_one_running_task() {
        let manager = Arc::new(ModuleUpdates::default());
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let threads = (0..8)
            .map(|index| {
                let manager = Arc::clone(&manager);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    manager.start("mock-runtime", &request(&format!("task-{index}")))
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let admitted = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(admitted.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(manager.list("mock-runtime").tasks.len(), 1);
    }

    #[test]
    fn malformed_identifiers_and_non_object_changes_are_rejected() {
        let manager = ModuleUpdates::default();
        for id in ["", "bad/id", "bad id", &"x".repeat(65)] {
            assert!(matches!(
                manager.start("mock-runtime", &request(id)),
                Err(StartError::Invalid)
            ));
        }
        let mut invalid = request("valid-id");
        invalid.changes = serde_json::json!([]);
        assert!(matches!(
            manager.start("mock-runtime", &invalid),
            Err(StartError::Invalid)
        ));
        assert!(manager.list("mock-runtime").tasks.is_empty());
    }

    #[tokio::test]
    async fn admission_replay_and_history_are_bounded() {
        let manager = ModuleUpdates::default();
        let (first, guard) = manager.start("mock-runtime", &request("one")).ok().unwrap();
        let (replayed, no_guard) = manager.start("mock-runtime", &request("one")).ok().unwrap();
        assert_eq!(first, replayed);
        assert!(no_guard.is_none());
        assert!(matches!(
            manager.start("mock-runtime", &request("two")),
            Err(StartError::Busy)
        ));
        let mut conflicting = request("one");
        conflicting.changes = serde_json::json!({ "example": false });
        assert!(matches!(
            manager.start("mock-runtime", &conflicting),
            Err(StartError::Identity)
        ));
        assert!(matches!(
            manager.start("another-runtime", &request("one")),
            Err(StartError::Namespace)
        ));
        manager.finish("one", None, None);
        drop(guard);
        assert_eq!(
            manager
                .start("mock-runtime", &request("one"))
                .ok()
                .unwrap()
                .0
                .status,
            ControlModuleUpdateStatus::Succeeded
        );
        for index in 0..MAX_TASKS + 2 {
            let id = format!("task-{index}");
            let (_, guard) = manager.start("mock-runtime", &request(&id)).ok().unwrap();
            manager.finish(&id, None, None);
            drop(guard);
        }
        let listed = manager.list("mock-runtime");
        assert_eq!(listed.tasks.len(), MAX_TASKS);
        assert!(
            listed
                .tasks
                .iter()
                .all(|task| task.status == ControlModuleUpdateStatus::Succeeded)
        );
        assert!(!listed.tasks.iter().any(|task| task.id == "one"));
    }
}
