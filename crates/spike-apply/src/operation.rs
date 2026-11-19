use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::lease;

pub(crate) struct Paths {
    pub(crate) run: PathBuf,
    pub(crate) state: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) etc: PathBuf,
    pub(crate) state_root: PathBuf,
    pub(crate) binary: PathBuf,
    pub(crate) proc: PathBuf,
}

impl Paths {
    pub(crate) fn from_env() -> Self {
        let etc = env_path("SPIKE_ETC", "/etc/spike");
        Self {
            run: env_path("SPIKE_RUN", "/run/spike/apply"),
            state: env_path("SPIKE_STATE", etc.join("control")),
            config: env_path("SPIKE_CONFIG", "/etc/config/spike"),
            state_root: env_path("SPIKE_STATE_ROOT", "/var/lib/spike"),
            binary: env_path("SPIKE_BINARY", "/usr/bin/spike"),
            proc: env_path("SPIKE_PROC", "/proc"),
            etc,
        }
    }

    pub(crate) fn prepare(&self) -> io::Result<()> {
        for dir in [
            &self.run,
            &self.operations(),
            &self.state,
            &self.state.join("core"),
        ] {
            crate::private_file::directory(dir)?;
        }
        Ok(())
    }

    pub(crate) fn journal_present(&self, name: &str) -> io::Result<bool> {
        match fs::symlink_metadata(self.state.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn operations(&self) -> PathBuf {
        self.run.join("operations")
    }

    pub(crate) fn status(&self, id: Option<&str>) -> Reply {
        let current;
        let id = match id.filter(|id| !id.is_empty()) {
            Some(id) => id,
            None => {
                current = lease::read_line(&self.run.join("current")).unwrap_or_default();
                &current
            }
        };
        if !valid_id(id) {
            return Reply::new(0, json!({"ok":true,"phase":"idle","result":"idle"}));
        }
        match self.project(id) {
            Ok(record) => Reply::new(0, json!(record)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Reply::error(4, "operation not found")
            }
            Err(_) => Reply::error(1, "operation state could not be read"),
        }
    }

    pub(crate) fn history(&self, limit: Option<&str>) -> Reply {
        let limit = limit.filter(|limit| !limit.is_empty()).unwrap_or("20");
        if !limit.bytes().all(|byte| byte.is_ascii_digit()) {
            return Reply::error(2, "invalid history limit");
        }
        // A limit beyond the shell's signed integer range fails its first comparison.
        let limit = limit.parse::<i64>().unwrap_or(1).clamp(1, 50) as usize;
        match self.project_history(limit) {
            Ok(records) => Reply::new(0, json!({"ok":true,"operations":records,"limit":limit})),
            Err(_) => Reply::error(1, "operation history could not be read"),
        }
    }

    fn project_history(&self, limit: usize) -> io::Result<Vec<Record>> {
        self.operation_ids()?
            .into_iter()
            .filter(|id| self.operations().join(id).join("state.json").exists())
            .take(limit)
            .map(|id| self.project(&id))
            .collect()
    }

    pub(crate) fn operation_ids(&self) -> io::Result<Vec<String>> {
        let entries = match fs::read_dir(self.operations()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry?;
            if let Ok(id) = entry.file_name().into_string()
                && id.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && entry.file_type()?.is_dir()
            {
                ids.push(id);
            }
        }
        ids.sort_unstable_by(|left, right| right.cmp(left));
        Ok(ids)
    }

    pub(crate) fn project(&self, id: &str) -> io::Result<Record> {
        self.project_with_lease(id, || lease::owns_live_lease(&self.run, id))
    }

    fn project_with_lease(
        &self,
        id: &str,
        owns_lease: impl FnOnce() -> bool,
    ) -> io::Result<Record> {
        if !valid_id(id) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let dir = self.operations().join(id);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let path = dir.join("state.json");
        let mut record = Record::read(&path, id)?;
        let live = owns_lease();
        if !live {
            record = Record::read(&path, id)?;
        }
        if !live && let Some(settled) = crate::proof::configuration_settled(self, id) {
            return Ok(settled);
        }
        if !live
            && record.pending_subscription_finalization()
            && let Some(proven) = crate::proof::profile_outcome(&dir, &record)
                .filter(|proven| proven.result == ResultState::Succeeded)
        {
            return Ok(proven);
        }
        if record.result == ResultState::Running && !live {
            if let Some(proven) = crate::proof::completed(self, &dir, &record) {
                return Ok(proven);
            }
            if !record.valid_action_taken()
                || !record
                    .action
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
                || record.action.is_empty()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            record.phase = "interrupted".into();
            record.result = ResultState::Failed;
            record.message = "The apply worker is no longer running; the transition outcome could not be confirmed".into();
        }
        Ok(record)
    }
}

pub(crate) fn env_path(name: &str, default: impl Into<PathBuf>) -> PathBuf {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map_or_else(|| default.into(), PathBuf::from)
}

pub(crate) fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResultState {
    Running,
    Succeeded,
    Failed,
    Idle,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Record {
    pub(crate) operation_id: String,
    pub(crate) action: String,
    pub(crate) phase: String,
    pub(crate) result: ResultState,
    pub(crate) message: String,
    pub(crate) action_taken: String,
    pub(crate) started_at: u64,
    pub(crate) updated_at: u64,
}

impl Record {
    pub(crate) fn pending_subscription_finalization(&self) -> bool {
        matches!(
            self.action.as_str(),
            "subscription" | "subscription-rollback"
        ) && self.phase == "finalize_failed"
            && self.result == ResultState::Failed
    }

    pub(crate) fn valid_action_taken(&self) -> bool {
        matches!(
            self.action_taken.as_str(),
            "none" | "start" | "stop" | "reload" | "restart" | "recover"
        )
    }

    pub(crate) fn fail(&mut self, message: &str) {
        self.phase = "failed".into();
        self.result = ResultState::Failed;
        self.message = message.into();
        self.updated_at = epoch();
    }

    pub(crate) fn write(&self, path: &Path) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        crate::private_file::sibling_write(path, &bytes)
    }

    pub(crate) fn read(path: &Path, id: &str) -> io::Result<Self> {
        let record: Self = serde_json::from_reader(lease::read_regular(path)?)?;
        if record.operation_id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "operation id mismatch",
            ));
        }
        Ok(record)
    }
}

pub(crate) struct Reply {
    code: u8,
    payload: Value,
}

impl Reply {
    pub(crate) fn new(code: u8, payload: Value) -> Self {
        Self { code, payload }
    }

    pub(crate) fn error(code: u8, error: &str) -> Self {
        Self::new(code, json!({"ok":false,"error":error}))
    }

    pub(crate) fn print(self) -> ExitCode {
        println!("{}", self.payload);
        self.code.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_during_lease_check_wins_over_the_initial_read() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let paths = Paths {
            run: root.join("run"),
            state: root.join("state"),
            config: root.join("config"),
            etc: root.join("etc"),
            state_root: root.join("state-root"),
            binary: root.join("spike"),
            proc: root.join("proc"),
        };
        let id = "100-1";
        let dir = paths.operations().join(id);
        fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state.json");
        let mut record = Record {
            operation_id: id.into(),
            action: "apply".into(),
            phase: "waiting_ready".into(),
            result: ResultState::Running,
            message: "mock-waiting".into(),
            action_taken: "start".into(),
            started_at: 100,
            updated_at: 100,
        };
        record.write(&state).unwrap();

        let projected = paths
            .project_with_lease(id, || {
                record.phase = "committed".into();
                record.result = ResultState::Succeeded;
                record.updated_at = 101;
                record.write(&state).unwrap();
                false
            })
            .unwrap();
        assert_eq!(projected.result, ResultState::Succeeded);
        assert_eq!(projected.phase, "committed");
        assert_eq!(projected.updated_at, 101);
    }
}
