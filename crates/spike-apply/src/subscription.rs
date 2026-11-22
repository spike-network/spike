use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::configuration::{IoMessage, Session};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, env_path, epoch, valid_id};
use crate::private_file::{directory, durable_copy, durable_write};
use crate::{journal, profile, proof, snapshot};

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

#[derive(Deserialize, Serialize)]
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

pub(crate) fn run(session: &mut Session<'_>, section: &str) -> Result<(), String> {
    let paths = session.host.paths;
    let input = session.freeze(&[])?;
    let name =
        crate::source::uci(&format!("spike.{section}.name"), Some(&input)).unwrap_or_default();
    let name = if name.is_empty() { section } else { &name };
    let name = format!(
        "{}.conf",
        String::from_utf8_lossy(
            &name
                .bytes()
                .map(|byte| {
                    if byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
                        byte
                    } else {
                        b'_'
                    }
                })
                .collect::<Vec<_>>()
        )
    );
    if !profile::valid_name(&name) {
        return Err("Invalid subscription Profile name".into());
    }
    let root = paths.etc.join("profiles");
    let state = paths.state_root.join("subscriptions").join(section);
    let stage = session.host.dir.join("subscription-stage");
    let rollback = session.record.action == "subscription-rollback";
    let result = if rollback {
        session.progress("validating", "Validating the previous subscription Profile")?;
        let previous = state.join("previous.conf");
        if !read_regular(&previous)
            .and_then(|file| file.metadata())
            .is_ok_and(|meta| meta.len() != 0)
            || read_regular(&root.join(&name)).is_err()
        {
            return Err("No previous subscription Profile is available".into());
        }
        session
            .host
            .check(&previous, false)
            .message("The previous subscription Profile is invalid")?;
        "rolled_back".to_owned()
    } else {
        directory(&stage).message("Preparing subscription download failed")?;
        session.progress("downloading", "Downloading and validating the subscription")?;
        let status = Command::new(paths.etc.join("scripts/update-subscription.sh"))
            .env("SPIKE_APPLY_MANAGED", "1")
            .env("SPIKE_SUBSCRIPTION_STAGE", &stage)
            .env("PROFILE_DIR", &root)
            .env(
                "SUBSCRIPTION_STATE_ROOT",
                paths.state_root.join("subscriptions"),
            )
            .env("SPIKE_CTL", env_path("SPIKE_CTL", "/usr/libexec/spike-ctl"))
            .env("SPIKE_CANDIDATE_UCI", &input)
            .arg(section)
            .status();
        if !status.is_ok_and(|status| status.success()) {
            let _ = failure(paths, &state, "download_failed");
            return Err(
                "Subscription download failed; the previous Profile and cache were retained".into(),
            );
        }
        read_line(&stage.join("state/last_result"))
            .message("Reading the staged subscription result failed")?
    };
    if result == "disabled" && !rollback {
        session.terminal(
            "committed",
            ResultState::Succeeded,
            "The subscription is disabled",
        );
        return Ok(());
    }
    let replacement = match result.as_str() {
        "rolled_back" if rollback => Some(state.join("previous.conf")),
        "updated" if !rollback => Some(stage.join("profile.conf")),
        "unchanged" if !rollback => None,
        _ => return Err("Invalid staged subscription result".into()),
    };
    let target = root.join(&name);
    let selected = replacement.as_deref().unwrap_or(&target);
    let mut content = read_regular(selected).message("Reading subscription content failed")?;
    let size_bytes = content
        .metadata()
        .message("Reading subscription content failed")?
        .len();
    if size_bytes == 0 {
        return Err("The subscription Profile is empty".into());
    }
    let digest =
        crate::digest::sha256(&mut content).message("Reading subscription content failed")?;
    let commit_dir = stage.join("commit");
    directory(&commit_dir).message("Preparing subscription snapshot failed")?;
    if !rollback {
        for key in METADATA {
            let value = read_metadata(&stage.join("state").join(key), key)
                .message("Invalid staged subscription metadata")?;
            write(&commit_dir, &format!("{PREFIX}{key}"), &value)
                .message("Preparing subscription snapshot failed")?;
        }
    }
    let profile = profile::Journal::prepare(session, &name, true)
        .message("Preparing subscription Profile recovery failed")?;
    let prepared = (|| -> io::Result<()> {
        let rotate = replacement.is_some() && profile.had;
        if rotate {
            journal::copy(
                &profile.dir.join("previous.conf"),
                &commit_dir.join(format!("{PREFIX}previous.conf")),
                0o600,
            )?;
        }
        let intent = Intent {
            operation_id: session.record.operation_id.clone(),
            section: section.into(),
            timestamp: epoch(),
            size_bytes,
            sha256: digest,
            result: Some(result),
            rotate_previous: Some(u8::from(rotate)),
        };
        durable_write(
            &commit_dir.join(format!("{PREFIX}json")),
            &serde_json::to_vec(&intent)?,
            0o600,
        )?;
        Ok(())
    })();
    if prepared.is_err() {
        journal::clear(&profile.dir).message("Cleaning up subscription Profile recovery failed")?;
        return Err("Preparing subscription snapshot failed".into());
    }
    profile
        .mark("mutation-intent", &session.record.operation_id)
        .message("Recording subscription mutation intent failed")?;
    if let Some(replacement) = replacement
        && journal::copy(&replacement, &profile.target, 0o640).is_err()
    {
        return profile::undo_file(
            session,
            &profile,
            "Installing the subscription Profile failed",
        );
    }
    session.subscription_commit = Some(commit_dir);
    let applied = session.apply("apply", Some(&profile));
    let committed = proof::committed_snapshot(paths, &session.record.operation_id)
        .is_some_and(|record| record.action == session.record.action);
    if !committed {
        if !rollback {
            let _ = failure(paths, &state, "apply_failed");
        }
        if let Err(error) = applied {
            if session.record.action_taken == "none" {
                return profile::undo_file(session, &profile, &error);
            }
            return Err(error);
        }
    } else {
        // Keep the operation visibly in flight until the cache marker is
        // durable. A committed snapshot must still be finalized after SIGTERM.
        session.record.phase = "finishing".into();
        session.record.result = ResultState::Running;
        session.record.message = "The runtime was applied; finalizing subscription state".into();
        session.record.updated_at = epoch();
        if let Err(error) = session.write_terminal() {
            eprintln!("Recording subscription finalization progress failed: {error}");
        }
        let latest = session.host.dir.join("subscription-finalize");
        let finalized = directory(&latest)
            .and_then(|()| snapshot::read(paths, &latest))
            .message("Reading the committed subscription snapshot failed")
            .and_then(|()| replay_from(session, "", &latest).map(|_| ()));
        if finalized.is_err() {
            session.terminal(
                "finalize_failed",
                ResultState::Failed,
                "The configuration was applied but subscription state finalization failed; recovery data was retained",
            );
            // Once durable, the snapshot owns all remaining recovery data.
            // Release the Profile journal so this subscription can retry the
            // cache commit without blocking on manual Profile recovery.
            if snapshot::ensure_durable(paths).is_ok() {
                session
                    .write_terminal()
                    .message("Recording the deferred subscription outcome failed")?;
                journal::clear(&profile.dir)
                    .message("Cleaning up subscription Profile recovery failed")?;
            }
            return Ok(());
        }
        session.terminal("committed", ResultState::Succeeded, COMMITTED);
    }
    if matches!(session.record.phase.as_str(), "committed" | "rolled_back") {
        session
            .write_terminal()
            .message("Recording the subscription outcome failed")?;
        journal::clear(&profile.dir).message("Cleaning up subscription Profile recovery failed")?;
    }
    Ok(())
}

fn failure(paths: &Paths, state: &Path, reason: &str) -> io::Result<()> {
    directory(&paths.state_root.join("subscriptions"))?;
    directory(state)?;
    write(state, "last_attempt", &epoch().to_string())?;
    write(state, "last_error", reason)?;
    write(state, "last_result", "failed")
}

pub(crate) fn replay(session: &mut Session<'_>, argument: &str) -> Result<bool, String> {
    replay_from(session, argument, &session.baseline.clone())
}

fn replay_from(session: &mut Session<'_>, argument: &str, baseline: &Path) -> Result<bool, String> {
    let paths = session.host.paths;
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
        profile::persist_outcome(
            paths,
            &session.record.operation_id,
            "committed",
            ResultState::Succeeded,
            REPLAYED,
            Some("none"),
        )
        .message("Recording the subscription retry outcome failed")?;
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
            .map(|key| {
                read_metadata(&baseline.join(format!("{PREFIX}{key}")), key)
                    .map(|value| (key, value))
            })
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
            crate::private_file::unlink(&state.join(key))?;
        }
    } else {
        for (key, value) in metadata {
            if value.is_empty() {
                crate::private_file::unlink(&state.join(key))?;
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

fn read_metadata(path: &Path, key: &str) -> io::Result<String> {
    let mut text = String::new();
    read_regular(path)?.take(258).read_to_string(&mut text)?;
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
