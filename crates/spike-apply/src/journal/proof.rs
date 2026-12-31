use std::io::Read;
use std::path::Path;

use serde::Deserialize;

use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, valid_id};

pub(crate) fn configuration_settled(paths: &Paths, id: &str) -> Option<Record> {
    let path = paths.state.join("configuration-recovery/settled.json");
    Record::read(&path, id).ok()?;
    let journal = crate::journal::Config::read(paths).ok()?;
    journal
        .receipt()
        .ok()
        .flatten()
        .filter(|record| record.operation_id == id)
}

pub(crate) fn completed(paths: &Paths, dir: &Path, record: &Record) -> Option<Record> {
    if let Some(active) = active_commit(paths, record) {
        return Some(active);
    }
    if let Some(profile) = profile_outcome(dir, record) {
        return Some(profile);
    }
    if !record.valid_action_taken() {
        return None;
    }
    if finalized_subscription(paths, dir, record) {
        let mut result = record.clone();
        set_result(
            &mut result,
            "committed",
            ResultState::Succeeded,
            "The previous subscription state was finalized; the runtime was not applied again",
        );
        result.action_taken = "none".into();
        result.subscription_result = Some("replayed".into());
        return Some(result);
    }
    crate::luci::outcome(paths, record)
        .or_else(|| crate::coordinator::outcome(paths, record))
        .or_else(|| core_outcome(paths, record))
}

pub(crate) fn profile_outcome(dir: &Path, record: &Record) -> Option<Record> {
    let outcome = Record::read(&dir.join("profile-outcome.json"), &record.operation_id).ok()?;
    let allowed = matches!(
        outcome.action.as_str(),
        "profile-write"
            | "profile-create"
            | "profile-delete"
            | "profile-recover"
            | "subscription"
            | "subscription-rollback"
    );
    let terminal = matches!(
        (outcome.phase.as_str(), outcome.result),
        ("committed", ResultState::Succeeded) | ("rolled_back", ResultState::Failed)
    );
    (allowed && terminal && outcome.valid_action_taken() && outcome.action == record.action)
        .then_some(outcome)
}

#[derive(Deserialize)]
struct Subscription {
    operation_id: String,
    section: String,
}

#[derive(Deserialize)]
struct Finalized {
    operation_id: String,
    source_operation_id: String,
    section: String,
    source_action: Option<String>,
}

fn active_commit(paths: &Paths, record: &Record) -> Option<Record> {
    let action = record.action.as_str();
    let subscription = matches!(action, "subscription" | "subscription-rollback");
    if !subscription
        && !matches!(
            action,
            "apply"
                | "start"
                | "stop"
                | "reload"
                | "uci-apply"
                | "profile-write"
                | "profile-create"
        )
    {
        return None;
    }
    let (committed, intent) = active_proof(paths, &record.operation_id)?;
    if committed.action != action {
        return None;
    }
    if subscription {
        let intent = intent?;
        if intent.operation_id != record.operation_id
            || !subscription_marker(paths, &intent.section, action, &intent.operation_id)
        {
            return None;
        }
    }
    Some(committed)
}

pub(crate) fn committed_snapshot(paths: &Paths, id: &str) -> Option<Record> {
    active_proof(paths, id).map(|(record, _)| record)
}

fn active_proof(paths: &Paths, id: &str) -> Option<(Record, Option<Subscription>)> {
    // Pin a single inode so the commit evidence and subscription intent
    // cannot come from two successive snapshots.
    let mut archive = tar::Archive::new(read_regular(&paths.state.join("active.snapshot")).ok()?);
    let mut committed: Option<Record> = None;
    let mut intent: Option<Subscription> = None;
    for entry in archive.entries().ok()? {
        let entry = entry.ok()?;
        let name = entry.path_bytes();
        match name.as_ref() {
            b"active.operation.json"
                if committed.is_none() && entry.header().entry_type().is_file() =>
            {
                committed = Some(serde_json::from_reader(entry.take(65_537)).ok()?);
            }
            b"active.subscription.json"
                if intent.is_none() && entry.header().entry_type().is_file() =>
            {
                intent = Some(serde_json::from_reader(entry.take(65_537)).ok()?);
            }
            b"active.operation.json" | b"active.subscription.json" => return None,
            _ => {}
        }
    }
    let committed = committed?;
    if committed.operation_id != id
        || committed.phase != "committed"
        || committed.result != ResultState::Succeeded
        || !committed.valid_action_taken()
    {
        return None;
    }
    Some((committed, intent))
}

fn finalized_subscription(paths: &Paths, dir: &Path, record: &Record) -> bool {
    let receipt = read_regular(&dir.join("subscription-finalization.json"))
        .ok()
        .and_then(|file| serde_json::from_reader::<_, Finalized>(file).ok());
    receipt.is_some_and(|receipt| {
        let action = receipt
            .source_action
            .as_deref()
            .unwrap_or("subscription-rollback");
        receipt.operation_id == record.operation_id
            && valid_id(&receipt.source_operation_id)
            && action == record.action
            && subscription_marker(
                paths,
                &receipt.section,
                action,
                &receipt.source_operation_id,
            )
    })
}

fn subscription_marker(paths: &Paths, section: &str, action: &str, id: &str) -> bool {
    if !valid_section(section) {
        return false;
    }
    let Some(name) = marker_name(action) else {
        return false;
    };
    read_line(
        &paths
            .state_root
            .join("subscriptions")
            .join(section)
            .join(name),
    )
    .is_ok_and(|marker| marker == id)
}

pub(crate) fn core_outcome(paths: &Paths, record: &Record) -> Option<Record> {
    if !matches!(record.action.as_str(), "core-install" | "core-rollback") {
        return None;
    }
    let journal = crate::core_journal::CoreJournal::read(paths).ok()?;
    let owner = journal.owner;
    let mut result = record.clone();
    if owner == record.operation_id && journal.committed {
        set_result(
            &mut result,
            "committed",
            ResultState::Succeeded,
            "The Core transition completed; operation status publication was interrupted",
        );
    } else {
        let restored = journal.restored?;
        if owner == record.operation_id {
            set_result(
                &mut result,
                "rolled_back",
                ResultState::Failed,
                "The Core transition failed; the previous Core was restored",
            );
        } else if record.action == "core-rollback" && restored == record.operation_id {
            set_result(
                &mut result,
                "committed",
                ResultState::Succeeded,
                "The interrupted Core transition was recovered; operation status publication was interrupted",
            );
        } else {
            return None;
        }
    }
    Some(result)
}

fn set_result(record: &mut Record, phase: &str, result: ResultState, message: &str) {
    record.phase = phase.into();
    record.result = result;
    record.message = message.into();
}

/// Subscription state file that records the last finalized operation.
pub(crate) fn marker_name(action: &str) -> Option<&'static str> {
    match action {
        "subscription" => Some("update_operation_id"),
        "subscription-rollback" => Some("rollback_operation_id"),
        _ => None,
    }
}

pub(crate) fn valid_section(section: &str) -> bool {
    !section.is_empty()
        && section
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
