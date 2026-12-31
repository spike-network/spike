use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::digest::sha256;
use crate::journal::exists;
use crate::lease::{Lease, read_line, read_regular};
use crate::operation::{Paths, Reply, epoch};

// Both package activation and online replacement call this under the same lease.
pub(crate) fn recovery_pending(paths: &Paths) -> io::Result<bool> {
    let legacy = paths.state_root.join("control");
    for state in [&paths.state, &legacy] {
        for name in [
            "core/recovery",
            "luci/recovery",
            "configuration-recovery",
            "profile-recovery",
        ] {
            if exists(&state.join(name))? {
                return Ok(true);
            }
        }
    }
    exists(&paths.etc.join("core/recovery"))
}

pub(crate) fn activate(paths: &Paths, destination: &Path) -> Reply {
    if !destination.is_absolute() || destination.file_name().is_none() {
        return Reply::error(2, "invalid coordinator destination");
    }
    if paths.prepare().is_err() {
        return Reply::error(
            1,
            "coordinator activation directories could not be prepared",
        );
    }
    let owner = format!("{}-{}", epoch(), std::process::id());
    let _lease = match Lease::acquire(&paths.run, &owner) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Reply::new(
                3,
                json!({"ok":false,"busy":true,"error":"another Spike transition is active"}),
            );
        }
        Err(_) => return Reply::error(1, "coordinator activation could not acquire the lease"),
    };
    let legacy = paths.state_root.join("control");
    match recovery_pending(paths) {
        Ok(false) => {}
        Ok(true) => {
            return Reply::new(
                4,
                json!({
                    "ok":false,"recovery_required":true,
                    "error":"finish Spike recovery before activating a new coordinator",
                }),
            );
        }
        Err(_) => {
            return Reply::error(1, "coordinator activation could not inspect recovery state");
        }
    }
    // prepare() already creates control/core. Import the legacy rollback
    // file individually, after recovery admission and under this same lease.
    let pending = paths.state.join("core/rollback-import.sha256");
    let Ok(imported) = import_rollback(paths, &legacy, &pending) else {
        return Reply::error(1, "the legacy Core rollback slot could not be migrated");
    };
    if replace_self(paths, destination).is_err() {
        return Reply::error(1, "coordinator activation failed");
    }
    // An old coordinator still needs its slot until the new image is durable.
    if imported.is_some_and(|source| crate::private_file::unlink(&source).is_err())
        || crate::private_file::unlink(&pending).is_err()
    {
        return Reply::error(1, "coordinator activated but rollback cleanup failed");
    }
    Reply::new(0, json!({"ok":true}))
}

fn legacy_slot(root: &Path) -> io::Result<Option<PathBuf>> {
    let core = root.join("core");
    for dir in [root, core.as_path()] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    let source = core.join("spike.rollback");
    Ok(exists(&source)?.then_some(source))
}

fn import_rollback(paths: &Paths, legacy: &Path, pending: &Path) -> io::Result<Option<PathBuf>> {
    let target = crate::core_journal::slot_path(paths);
    // A retry may replace our own interrupted copy, never an independently
    // installed slot. The old coordinator may have rotated its slot meanwhile.
    let staged = if exists(&target)? {
        if !exists(pending)? {
            return Ok(None);
        }
        let digest = read_line(pending)?;
        if digest != sha256(read_regular(&target)?)? {
            return Ok(None);
        }
        Some(digest)
    } else {
        None
    };
    // The persistent layout succeeded the volatile one. Leave any older
    // duplicate untouched rather than importing it over a newer slot.
    let source = match legacy_slot(&paths.etc)? {
        Some(source) => source,
        None => match legacy_slot(legacy)? {
            Some(source) => source,
            None => return Ok(None),
        },
    };
    if source == target {
        return Ok(None);
    }
    let mut binary = read_regular(&source)?;
    if binary.metadata()?.len() == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let digest = sha256(&mut binary)?;
    if let Some(previous) = staged {
        if previous == digest {
            fs::File::open(paths.state.join("core"))?.sync_all()?;
            return Ok(Some(source));
        }
        crate::private_file::unlink(&target)?;
    }
    std::io::Seek::rewind(&mut binary)?;
    crate::private_file::durable_write(pending, digest.as_bytes(), 0o600)?;
    crate::private_file::create_new(&target, binary, 0o755)?;
    fs::File::open(paths.state.join("core"))?.sync_all()?;
    Ok(Some(source))
}

fn replace_self(paths: &Paths, destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) if !metadata.is_file() => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let executable = std::env::current_exe()?;
    crate::coordinator::activate_package(paths, destination, read_regular(&executable)?)
}
