//! The launcher always executes spike-apply.active. Its atomic replacement is
//! the commit point. Key backups by the digest of the image that replaced them,
//! so an interruption on either side leaves the correct rollback slot visible.
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::configuration::{IoMessage, Session, check_interrupted};
use crate::digest::sha256;
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, Reply, ResultState};
use crate::private_file::{directory, durable_copy, staged_copy};
use crate::updates::{Product, luci_root};
use crate::{activation, journal, release};

const PREFLIGHT: &str = "Coordinator preflight failed";
const FAILED: &str = "Coordinator activation failed";
const UNAVAILABLE: &str = "Coordinator rollback is unavailable";
const INSTALLED: &str = "Coordinator installed successfully";
const ROLLED_BACK: &str = "Coordinator rolled back successfully";
const PROTOCOL: u32 = 1;

pub(crate) fn info() -> Reply {
    Reply::new(
        0,
        json!({"ok":true, "coordinator_api":PROTOCOL, "version":crate::VERSION,
        "target": release::target()}),
    )
}

fn active() -> PathBuf {
    luci_root().join("usr/libexec/spike-apply.active")
}

fn digest(path: &Path) -> io::Result<String> {
    sha256(read_regular(path)?)
}

// A release from before self-update must never replace the only coordinator
// capable of rolling it back. Launch candidates before touching the active file.
fn probe(path: &Path, expected: Option<&str>) -> io::Result<()> {
    let output = Command::new(path)
        .arg("coordinator-info")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let version = report["version"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidData)?;
    if !output.status.success()
        || report["ok"] != true
        || report["coordinator_api"] != PROTOCOL
        || report["target"].as_str() != release::target()
        || release::target().is_none()
        || version.len() > 96
        || semver::Version::parse(version).is_err()
        || expected.is_some_and(|v| v != version)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    release::checked_version(path, "spike-apply", version)?;
    // Exercise the read-only command used by LuCI, not just a version string.
    let status = Command::new(path)
        .arg("update-status")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    let data: Value = serde_json::from_slice(&status.stdout)?;
    if !status.status.success()
        || data["ok"] != true
        || data["apply"]["installed"] != version
        || !["apply", "core", "luci"]
            .iter()
            .all(|name| data[*name]["prepared"].is_string())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn slot(paths: &Paths, installed: &str) -> PathBuf {
    paths.state.join("apply").join(installed)
}

fn previous(dir: &Path) -> io::Result<PathBuf> {
    let binary = dir.join("previous");
    if !fs::symlink_metadata(dir)?.is_dir() || digest(&binary)? != read_line(&dir.join("sha256"))? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(binary)
}

pub(crate) fn rollback_available(paths: &Paths) -> bool {
    paths.state.join("apply").is_dir()
        && digest(&active())
            .and_then(|id| previous(&slot(paths, &id)))
            .is_ok()
}

pub(crate) fn outcome(paths: &Paths, record: &Record) -> Option<Record> {
    let message = match record.action.as_str() {
        "apply-install" => INSTALLED,
        "apply-rollback" => ROLLED_BACK,
        _ => return None,
    };
    let dir = slot(paths, &digest(&active()).ok()?);
    if read_line(&dir.join("operation-id")).ok()? != record.operation_id
        || read_line(&dir.join("action")).ok()? != record.action
    {
        return None;
    }
    let mut settled = record.clone();
    settled.phase = "committed".into();
    settled.result = ResultState::Succeeded;
    settled.message = message.into();
    Some(settled)
}

fn save_previous(session: &Session<'_>, current: &str, next: &str) -> io::Result<()> {
    let paths = session.paths();
    let root = paths.state.join("apply");
    directory(&root)?;
    File::open(&paths.state)?.sync_all()?;
    journal::discard_staging(&root)?;
    // Reclaim only inactive, content-addressed slots from interrupted attempts.
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(id) = name.to_str()
            && crate::snapshot::valid_digest(id)
            && id != current
        {
            journal::clear(&entry.path())?;
        }
    }
    let stage = journal::staging(&root)?;
    durable_copy(
        &stage.path().join("previous"),
        read_regular(&active())?,
        0o700,
    )?;
    journal::write(stage.path(), "sha256", current)?;
    journal::write(stage.path(), "operation-id", session.operation_id())?;
    journal::write(stage.path(), "action", session.action())?;
    previous(stage.path())?;
    journal::publish_dir(stage, &slot(paths, next))
}

pub(crate) fn run(session: &mut Session<'_>, action: &str, argument: &str) -> Result<(), String> {
    let paths = session.paths();
    let program = active();
    let parent = program.parent().ok_or(PREFLIGHT)?;
    if activation::recovery_pending(paths).message(PREFLIGHT)? {
        return Err("Coordinator recovery is required".into());
    }
    let current = digest(&program).message(PREFLIGHT)?;
    probe(&program, None).message(PREFLIGHT)?;
    let rollback = action == "apply-rollback";
    let (payload, version) = if rollback {
        (previous(&slot(paths, &current)).message(UNAVAILABLE)?, None)
    } else if action == "apply-install" {
        let version = argument.strip_prefix("prepared:").ok_or(PREFLIGHT)?;
        (Product::Apply.verified(paths, version)?, Some(version))
    } else {
        Product::Apply.clear(paths).message(PREFLIGHT)?;
        let (package, archive) = release::verified_archive(session, Product::Apply, argument)?;
        let payload = session.work_path("core/spike-apply");
        release::extract(&archive, &format!("{package}/spike-apply"), &payload)
            .message(PREFLIGHT)?;
        (payload, Some(argument))
    };
    session.progress(
        "validating_coordinator",
        "Validating the coordinator update",
    )?;
    if action == "apply-prepare" {
        probe(&payload, version).message(PREFLIGHT)?;
        check_interrupted()?;
        return Product::Apply.save(session, argument, &payload);
    }

    // Execute the exact copy to be renamed on the destination filesystem.
    // Close the writable descriptor before exec (ETXTBSY on Linux).
    let staged = staged_copy(parent, read_regular(&payload).message(PREFLIGHT)?, 0o755)
        .message(PREFLIGHT)?
        .into_temp_path();
    let next = digest(&staged).message(PREFLIGHT)?;
    if next != digest(&payload).message(PREFLIGHT)? {
        return Err(PREFLIGHT.into());
    }
    probe(&staged, version).message(PREFLIGHT)?;
    session.progress("installing_coordinator", "Installing the coordinator")?;
    if next != current {
        save_previous(session, &current, &next).message(FAILED)?;
        check_interrupted()?;
        if digest(&program).message(FAILED)? != current {
            return Err(FAILED.into());
        }
        staged
            .persist(&program)
            .map_err(|e| e.error)
            .message(FAILED)?;
        // If directory sync fails, retain both generations. Whichever active
        // name survives a reboot selects its own verified rollback image.
        if File::open(parent).and_then(|dir| dir.sync_all()).is_ok() {
            let old = slot(paths, &current);
            if old.is_dir() {
                let _ = journal::clear(&old);
            }
        }
    }
    let _ = Product::Apply.clear(paths);
    session.terminal(
        "committed",
        ResultState::Succeeded,
        if rollback { ROLLED_BACK } else { INSTALLED },
    );
    Ok(())
}
