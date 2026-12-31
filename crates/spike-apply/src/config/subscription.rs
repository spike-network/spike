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
use crate::{journal, proof, snapshot};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validator_key: Option<String>,
    result: Option<String>,
    rotate_previous: Option<u8>,
}

fn profile_name(section: &str, input: &Path) -> String {
    let name =
        crate::source::uci(&format!("spike.{section}.name"), Some(input)).unwrap_or_default();
    let name = if name.is_empty() { section } else { &name };
    let mut target: String = name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
                char::from(byte)
            } else {
                '_'
            }
        })
        .collect();
    target.push_str(".conf");
    target
}

pub(crate) fn run(session: &mut Session<'_>, section: &str) -> Result<(), String> {
    if !proof::valid_section(section) {
        return Err("Invalid subscription section".into());
    }
    let paths = session.paths();
    let input = session.freeze(&[])?;
    let sections = crate::source::subscription_sections(&input)
        .message("Reading subscription sections failed")?;
    if !sections.iter().any(|id| id == section) {
        return Err("Subscription section was not found".into());
    }
    let name = profile_name(section, &input);
    if sections
        .iter()
        .any(|id| id != section && profile_name(id, &input) == name)
    {
        return Err("Multiple subscriptions use the same Profile file".into());
    }
    if !journal::valid_profile_name(&name) {
        return Err("Invalid subscription Profile name".into());
    }
    let root = paths.etc.join("profiles");
    let state = paths.state_root.join("subscriptions").join(section);
    let stage = session.work_path("subscription-stage");
    let rollback = session.action() == "subscription-rollback";
    // A validator is only reusable for the same frozen URL, section and
    // destination. Persist a digest, never a second copy of the URL.
    let validator_key = if rollback {
        None
    } else {
        crate::source::uci(&format!("spike.{section}.url"), Some(&input))
            .ok()
            .filter(|url| !url.is_empty())
            .map(|url| crate::digest::sha256(format!("{section}\0{name}\0{url}").as_bytes()))
            .transpose()
            .message("Preparing the subscription identity failed")?
    };
    let expected = validator_key
        .as_ref()
        .filter(|key| read_line(&state.join("validator_key")).is_ok_and(|value| &value == *key))
        .and_then(|_| read_line(&state.join("sha256")).ok())
        .filter(|hash| snapshot::valid_digest(hash));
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
            .check_profile(&previous, false)
            .message("The previous subscription Profile is invalid")?;
        "rolled_back".to_owned()
    } else {
        directory(&stage).message("Preparing subscription download failed")?;
        session.progress("downloading", "Downloading and validating the subscription")?;
        let status = Command::new(paths.etc.join("scripts/update-subscription.sh"))
            .env("SPIKE_APPLY_MANAGED", "1")
            .env("SPIKE_SUBSCRIPTION_STAGE", &stage)
            .env(
                "SPIKE_SUBSCRIPTION_SHA256",
                expected.as_deref().unwrap_or_default(),
            )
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
        session.set_subscription_result("disabled");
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
    session.set_subscription_result(&result);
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
    if result == "unchanged" {
        // An identical HTTP 200 carries fresh evidence even on a cache miss.
        // A 304 has no body, so it must agree with the prior committed digest.
        let verified = match read_regular(&stage.join("identical.conf")) {
            Ok(file) => crate::digest::sha256(file).is_ok_and(|hash| hash == digest),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                expected.as_ref() == Some(&digest)
            }
            Err(_) => false,
        };
        if !verified {
            let _ = failure(paths, &state, "validation_failed");
            return Err("The local subscription Profile no longer matches the download".into());
        }
    }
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
    let profile = session
        .prepare_profile(&name, true)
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
            operation_id: session.operation_id().to_owned(),
            section: section.into(),
            timestamp: epoch(),
            size_bytes,
            sha256: digest,
            validator_key,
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
        .mark("mutation-intent", session.operation_id())
        .message("Recording subscription mutation intent failed")?;
    if let Some(replacement) = replacement
        && journal::copy(&replacement, &profile.target, 0o640).is_err()
    {
        return session.undo_profile(&profile, "Installing the subscription Profile failed");
    }
    let applied = session.apply_with_subscription_commit(commit_dir, &profile);
    let committed = proof::committed_snapshot(paths, session.operation_id())
        .is_some_and(|record| record.action == session.action());
    if !committed {
        if !rollback {
            let _ = failure(paths, &state, "apply_failed");
        }
        if let Err(error) = applied {
            if session.took_no_action() {
                return session.undo_profile(&profile, &error);
            }
            return Err(error);
        }
    } else {
        // Keep the operation visibly in flight until the cache marker is
        // durable. A committed snapshot must still be finalized after SIGTERM.
        session.mark_finishing("The runtime was applied; finalizing subscription state");
        let latest = session.work_path("subscription-finalize");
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
    if session.is_settled() {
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
    let baseline = session.baseline_path("");
    replay_from(session, argument, &baseline)
}

fn replay_from(session: &mut Session<'_>, argument: &str, baseline: &Path) -> Result<bool, String> {
    let paths = session.paths();
    let Some((intent, record)) = read_intent(baseline)
        .message("Pending subscription state could not be read; no new transition was started")?
    else {
        return Ok(false);
    };
    let marker = proof::marker_name(&record.action).expect("validated subscription action");
    let state = paths.state_root.join("subscriptions").join(&intent.section);
    let already_finalized =
        read_line(&state.join(marker)).is_ok_and(|value| value == intent.operation_id);
    let retry =
        !already_finalized && session.action() == record.action && argument == intent.section;
    if retry {
        session.set_subscription_result("replayed");
        session.progress("finishing", "Finalizing the previous subscription state")?;
    }
    let finalized = (|| -> io::Result<()> {
        if retry {
            let receipt = json!({
                "operation_id": session.operation_id(),
                "source_operation_id": intent.operation_id,
                "source_action": record.action,
                "section": intent.section,
            });
            crate::private_file::sibling_write(
                &session.work_path("subscription-finalization.json"),
                &serde_json::to_vec(&receipt)?,
            )?;
        }
        if !already_finalized {
            snapshot::ensure_durable(paths)?;
            finalize(paths, baseline, &state, &intent, &record, marker)?;
        }
        crate::outcome::persist(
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
        crate::outcome::persist(
            paths,
            session.operation_id(),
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
        || !proof::valid_section(&intent.section)
        || !snapshot::valid_digest(&intent.sha256)
        || intent
            .validator_key
            .as_deref()
            .is_some_and(|v| !snapshot::valid_digest(v))
        || proof::marker_name(&record.action).is_none()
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
    if let Some(key) = &intent.validator_key
        && !rollback
    {
        write(state, "validator_key", key)?;
    } else {
        // Rollbacks and legacy snapshots have no verifiable origin.
        crate::private_file::unlink(&state.join("validator_key"))?;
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
