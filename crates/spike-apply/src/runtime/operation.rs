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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) subscription_result: Option<String>,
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
