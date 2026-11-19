use std::fs;
use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};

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

pub(crate) fn configuration_receipt(journal: &crate::journal::Config, settled: &Record) -> bool {
    if !journal.mutation || !settled.valid_action_taken() {
        return false;
    }
    let committed = settled.phase == "committed" && settled.result == ResultState::Succeeded;
    let rolled_back = settled.phase == "rolled_back" && settled.result == ResultState::Failed;
    if settled.operation_id == journal.owner {
        settled.action == journal.action
            && (rolled_back || (journal.action == "restart" && committed))
    } else {
        settled.action == "config-recover" && committed
    }
}

pub(crate) fn baseline_identity(dir: &Path, allow_empty: bool) -> io::Result<String> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hashes = String::new();
    for name in crate::journal::BASELINE {
        let path = dir.join(name);
        if (name == "active.uci" && !allow_empty) || exists(&path) {
            use std::fmt::Write;
            let hash = sha256(read_regular(&path)?)?;
            let _ = writeln!(hashes, "{hash}  {name}");
        }
    }
    if hashes.is_empty() {
        hashes.push('\n');
    }
    Ok(hex::encode(Sha256::digest(hashes)))
}

pub(crate) fn sha256(mut reader: impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let bytes = reader.read(&mut buffer)?;
        if bytes == 0 {
            break;
        }
        hasher.update(&buffer[..bytes]);
    }
    Ok(hex::encode(hasher.finalize()))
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
        return Some(result);
    }
    core_outcome(paths, record)
}

fn profile_outcome(dir: &Path, record: &Record) -> Option<Record> {
    let outcome = Record::read(&dir.join("profile-outcome.json"), &record.operation_id).ok()?;
    let allowed = matches!(
        outcome.action.as_str(),
        "profile-write"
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
            "apply" | "start" | "stop" | "reload" | "uci-apply" | "profile-write"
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

pub(crate) fn pending_subscription(paths: &Paths, baseline: &Path) -> io::Result<bool> {
    let source = match read_regular(&baseline.join("active.subscription.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let intent: Subscription = serde_json::from_reader(source)?;
    let record: Record =
        serde_json::from_reader(read_regular(&baseline.join("active.operation.json"))?)?;
    if !valid_id(&intent.operation_id) || record.operation_id != intent.operation_id {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(!subscription_marker(
        paths,
        &intent.section,
        &record.action,
        &intent.operation_id,
    ))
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
    if section.is_empty()
        || !section
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return false;
    }
    let name = match action {
        "subscription" => "update_operation_id",
        "subscription-rollback" => "rollback_operation_id",
        _ => return false,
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

fn core_outcome(paths: &Paths, record: &Record) -> Option<Record> {
    if !matches!(record.action.as_str(), "core-install" | "core-rollback") {
        return None;
    }
    let dir = paths.state.join("core/recovery");
    if !fs::symlink_metadata(&dir).ok()?.is_dir() {
        return None;
    }
    let field = |name: &str| read_line(&dir.join(name)).ok();
    let owner = field("operation-id")?;
    let pid = field("worker-pid")?;
    let had_binary = field("had-binary")?;
    let was_running = field("was-running")?;
    if !valid_id(&owner)
        || pid.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || !matches!(
            (had_binary.as_str(), was_running.as_str()),
            ("0", "0") | ("1", "0" | "1")
        )
    {
        return None;
    }
    let mut intent = None;
    let mut committed = None;
    let mut restored = None;
    for (name, marker) in [
        ("mutation-intent", &mut intent),
        ("committed", &mut committed),
        ("restored", &mut restored),
    ] {
        if exists(&dir.join(name)) {
            let id = field(name)?;
            if !valid_id(&id) || (name != "restored" && id != owner) {
                return None;
            }
            *marker = Some(id);
        }
    }
    if (committed.is_some() && intent.is_none()) || field("operation-id")? != owner {
        return None;
    }
    let mut result = record.clone();
    if owner == record.operation_id && committed.is_some() {
        set_result(
            &mut result,
            "committed",
            ResultState::Succeeded,
            "The Core transition completed; operation status publication was interrupted",
        );
    } else {
        let restored = restored?;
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

fn exists(path: &Path) -> bool {
    // An unreadable path cannot be interpreted as absent evidence.
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}
