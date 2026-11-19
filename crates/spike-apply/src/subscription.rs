use std::fs;
use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use crate::configuration::{IoMessage, Session};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, valid_id};
use crate::private_file::{directory, durable_copy, durable_write};
use crate::{profile, publication, snapshot};

const METADATA: [&str; 6] = [
    "etag",
    "last_modified",
    "upload",
    "download",
    "total",
    "expire",
];
const PREFIX: &str = "active.subscription.";
const COMMITTED: &str = "The subscription Profile and cache state were committed";
const REPLAYED: &str =
    "The previous subscription state was finalized; the runtime was not applied again";

#[derive(Deserialize)]
struct Intent {
    operation_id: String,
    section: String,
    timestamp: u64,
    size_bytes: u64,
    sha256: String,
    result: Option<String>,
    rotate_previous: Option<u8>,
}

pub(crate) fn marker(action: &str) -> Option<&'static str> {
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

pub(crate) fn replay(session: &mut Session<'_>, argument: &str) -> Result<bool, String> {
    let paths = session.host.paths;
    let baseline = &session.baseline;
    let Some((intent, record)) = read_intent(baseline)
        .message("Pending subscription state could not be read; no new transition was started")?
    else {
        return Ok(false);
    };
    let marker = marker(&record.action).expect("validated subscription action");
    let state = paths.state_root.join("subscriptions").join(&intent.section);
    let already_finalized =
        read_line(&state.join(marker)).is_ok_and(|value| value == intent.operation_id);
    let retry =
        !already_finalized && session.record.action == record.action && argument == intent.section;
    let finalized = (|| -> io::Result<()> {
        if retry {
            let receipt = json!({
                "operation_id": session.record.operation_id,
                "source_operation_id": intent.operation_id,
                "source_action": record.action,
                "section": intent.section,
            });
            crate::private_file::sibling_write(
                &session.host.dir.join("subscription-finalization.json"),
                &serde_json::to_vec(&receipt)?,
            )?;
        }
        if !already_finalized {
            snapshot::ensure_durable(paths)?;
            finalize(paths, baseline, &state, &intent, &record, marker)?;
        }
        profile::persist_outcome(
            paths,
            &record.operation_id,
            "committed",
            ResultState::Succeeded,
            COMMITTED,
            Some(&record.action_taken),
        )
    })();
    finalized
        .message("Pending subscription state finalization failed; no new transition was started")?;
    if retry {
        session.terminal("committed", ResultState::Succeeded, REPLAYED);
    }
    Ok(retry)
}

fn read_intent(baseline: &Path) -> io::Result<Option<(Intent, Record)>> {
    let input = match read_regular(&baseline.join(format!("{PREFIX}json"))) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            for entry in fs::read_dir(baseline)? {
                if entry?.file_name().to_string_lossy().starts_with(PREFIX) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let intent: Intent = serde_json::from_reader(input.take(65537))?;
    let record = Record::read(
        &baseline.join("active.operation.json"),
        &intent.operation_id,
    )?;
    if !valid_id(&intent.operation_id)
        || !valid_section(&intent.section)
        || !snapshot::valid_digest(&intent.sha256)
        || marker(&record.action).is_none()
        || record.phase != "committed"
        || record.result != ResultState::Succeeded
        || !record.valid_action_taken()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some((intent, record)))
}

fn finalize(
    paths: &Paths,
    baseline: &Path,
    state: &Path,
    intent: &Intent,
    record: &Record,
    marker: &str,
) -> io::Result<()> {
    let rollback = record.action == "subscription-rollback";
    let (result, rotate) = if rollback {
        (
            intent.result.as_deref().unwrap_or("rolled_back"),
            intent.rotate_previous.unwrap_or(1),
        )
    } else {
        (
            intent.result.as_deref().ok_or(io::ErrorKind::InvalidData)?,
            intent.rotate_previous.ok_or(io::ErrorKind::InvalidData)?,
        )
    };
    if !matches!(
        (rollback, result, rotate),
        (true, "rolled_back", 1) | (false, "updated", 0 | 1) | (false, "unchanged", 0)
    ) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let previous = baseline.join(format!("{PREFIX}previous.conf"));
    let previous = match (rotate, read_regular(&previous)) {
        (1, Ok(file)) => Some(file),
        (0, Err(error)) if error.kind() == io::ErrorKind::NotFound => None,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let metadata = if rollback {
        Vec::new()
    } else {
        METADATA
            .into_iter()
            .map(|key| read_metadata(baseline, key).map(|value| (key, value)))
            .collect::<io::Result<Vec<_>>>()?
    };
    directory(&paths.state_root.join("subscriptions"))?;
    directory(state)?;
    if let Some(previous) = previous {
        durable_copy(&state.join("previous.conf"), previous, 0o600)?;
    }
    let timestamp = intent.timestamp.to_string();
    if result != "unchanged" {
        write(state, "last_success", &timestamp)?;
    }
    write(state, "size_bytes", &intent.size_bytes.to_string())?;
    write(state, "sha256", &intent.sha256)?;
    write(state, "last_error", "")?;
    if rollback {
        for key in ["etag", "last_modified"] {
            publication::unlink(&state.join(key))?;
        }
    } else {
        for (key, value) in metadata {
            if value.is_empty() {
                publication::unlink(&state.join(key))?;
            } else {
                write(state, key, &value)?;
            }
        }
        write(state, "last_attempt", &timestamp)?;
    }
    write(state, "last_result", result)?;
    // This marker is the final proof that the state can be projected as complete.
    write(state, marker, &intent.operation_id)
}

fn read_metadata(baseline: &Path, key: &str) -> io::Result<String> {
    let path = baseline.join(format!("{PREFIX}{key}"));
    let mut text = String::new();
    read_regular(&path)?.take(258).read_to_string(&mut text)?;
    if text.len() > 257 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    text.truncate(text.trim_end_matches('\n').len());
    if !matches!(key, "etag" | "last_modified") && !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn write(state: &Path, key: &str, value: &str) -> io::Result<()> {
    durable_write(&state.join(key), format!("{value}\n").as_bytes(), 0o600)
}
