//! Durable Profile outcome records that status projection prefers over state.json.

use std::fs;
use std::io;

use crate::operation::{Paths, Record, ResultState, epoch};
use crate::proof;

/// Records the settled outcome of a Profile or subscription operation.
pub(crate) fn persist(
    paths: &Paths,
    id: &str,
    phase: &str,
    result: ResultState,
    message: &str,
    taken: Option<&str>,
) -> io::Result<()> {
    let dir = paths.operations().join(id);
    let mut record = match Record::read(&dir.join("state.json"), id) {
        Ok(record)
            if record.result == ResultState::Running
                || (record.pending_subscription_finalization()
                    && phase == "committed"
                    && result == ResultState::Succeeded) =>
        {
            record
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !fs::symlink_metadata(&dir)?.is_dir()
        || !matches!(
            record.action.as_str(),
            "profile-write"
                | "profile-create"
                | "profile-delete"
                | "profile-recover"
                | "subscription"
                | "subscription-rollback"
        )
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if record.pending_subscription_finalization()
        && proof::profile_outcome(&dir, &record)
            .is_some_and(|outcome| outcome.result == ResultState::Succeeded)
    {
        return Ok(());
    }
    record.phase = phase.into();
    record.result = result;
    record.message = message.into();
    record.updated_at = epoch();
    if let Some(taken) = taken {
        record.action_taken = taken.into();
    }
    if !record.valid_action_taken() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    record.write(&dir.join("profile-outcome.json"))
}
