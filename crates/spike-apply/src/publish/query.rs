//! Read-only status and history.
//!
//! A query never recovers or writes a terminal state. When the worker that
//! owns an operation is gone, the record is re-read and the committed
//! evidence in [`proof`] decides what the operation achieved.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::json;

use crate::lease;
use crate::operation::{Paths, Record, Reply, ResultState, valid_id};
use crate::proof;

pub(crate) fn status(paths: &Paths, id: Option<&str>) -> Reply {
    let current;
    let id = match id.filter(|id| !id.is_empty()) {
        Some(id) => id,
        None => {
            current = lease::read_line(&paths.run.join("current")).unwrap_or_default();
            &current
        }
    };
    if !valid_id(id) {
        return Reply::new(0, json!({"ok":true,"phase":"idle","result":"idle"}));
    }
    match project(paths, id) {
        Ok(record) => Reply::new(0, json!(record)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Reply::error(4, "operation not found")
        }
        Err(_) => Reply::error(1, "operation state could not be read"),
    }
}

pub(crate) fn history(paths: &Paths, limit: Option<&str>) -> Reply {
    let limit = limit.filter(|limit| !limit.is_empty()).unwrap_or("20");
    if !limit.bytes().all(|byte| byte.is_ascii_digit()) {
        return Reply::error(2, "invalid history limit");
    }
    // A limit beyond the shell's signed integer range fails its first comparison.
    let limit = limit.parse::<i64>().unwrap_or(1).clamp(1, 50) as usize;
    match project_history(paths, limit) {
        Ok(records) => Reply::new(0, json!({"ok":true,"operations":records,"limit":limit})),
        Err(_) => Reply::error(1, "operation history could not be read"),
    }
}

fn project_history(paths: &Paths, limit: usize) -> io::Result<Vec<Record>> {
    paths
        .operation_ids()?
        .into_iter()
        .filter(|id| paths.operations().join(id).join("state.json").exists())
        .take(limit)
        .map(|id| project(paths, &id))
        .collect()
}

pub(crate) fn project(paths: &Paths, id: &str) -> io::Result<Record> {
    let mut record = project_with_lease(paths, id, || lease::owns_live_lease(&paths.run, id))?;
    if record.result != ResultState::Succeeded {
        record.subscription_result = None;
    }
    Ok(record)
}

fn project_with_lease(
    paths: &Paths,
    id: &str,
    owns_lease: impl FnOnce() -> bool,
) -> io::Result<Record> {
    if !valid_id(id) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let dir = paths.operations().join(id);
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let path = dir.join("state.json");
    let mut record = Record::read(&path, id)?;
    let live = owns_lease();
    if !live {
        record = Record::read(&path, id)?;
    }
    if !live && let Some(settled) = proof::configuration_settled(paths, id) {
        return Ok(settled);
    }
    if !live
        && record.pending_subscription_finalization()
        && let Some(proven) = proof::profile_outcome(&dir, &record)
            .filter(|proven| proven.result == ResultState::Succeeded)
    {
        return Ok(proven);
    }
    if record.result == ResultState::Running && !live {
        if let Some(proven) = completed(paths, &dir, &record) {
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
        record.message =
            "The apply worker is no longer running; the transition outcome could not be confirmed"
                .into();
    }
    Ok(record)
}

fn completed(paths: &Paths, dir: &Path, record: &Record) -> Option<Record> {
    if let Some(active) = proof::active_commit(paths, record) {
        return Some(active);
    }
    if let Some(profile) = proof::profile_outcome(dir, record) {
        return Some(profile);
    }
    if !record.valid_action_taken() {
        return None;
    }
    proof::subscription_outcome(paths, dir, record)
        .or_else(|| crate::luci::outcome(paths, record))
        .or_else(|| crate::coordinator::outcome(paths, record))
        .or_else(|| proof::core_outcome(paths, record))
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
            subscription_result: None,
            started_at: 100,
            updated_at: 100,
        };
        record.write(&state).unwrap();

        let projected = project_with_lease(&paths, id, || {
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
