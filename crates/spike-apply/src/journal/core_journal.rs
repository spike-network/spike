use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::journal::{self, bool_field, exists, valid_marker};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, valid_id};
use crate::private_file::remove;

pub(crate) struct CoreJournal {
    pub(crate) dir: PathBuf,
    pub(crate) owner: String,
    pid: String,
    pub(crate) had_binary: bool,
    pub(crate) running: bool,
    pub(crate) mutation: bool,
    pub(crate) committed: bool,
    pub(crate) restored: Option<String>,
    rollback_intent: bool,
    had_rollback: Option<bool>,
}

impl CoreJournal {
    pub(crate) fn prepare(paths: &Paths, owner: &str, running: bool) -> io::Result<Self> {
        let core = paths.state.join("core");
        let target = core.join("recovery");
        if exists(&target)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let stage = journal::staging(&core)?;
        let had_binary = exists(&paths.binary)?;
        if running && !had_binary {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if had_binary {
            let previous = stage.path().join("previous");
            backup_installed(&paths.binary, &previous)?;
            pin_digest(stage.path(), "previous", &previous)?;
        }
        // Retain the original rollback slot without writing another full copy
        // where the persistent filesystem supports hard links.
        let slot = core.join("spike.rollback");
        let had_rollback = had_binary && exists(&slot)?;
        if had_rollback {
            let previous = stage.path().join("rollback-previous");
            link_or_copy(&slot, &previous)?;
            pin_digest(stage.path(), "rollback-previous", &previous)?;
        }
        let pid = std::process::id().to_string();
        for (name, value) in [
            ("operation-id", owner.to_owned()),
            ("worker-pid", pid),
            ("had-binary", u8::from(had_binary).to_string()),
            ("was-running", u8::from(running).to_string()),
            ("had-rollback", u8::from(had_rollback).to_string()),
        ] {
            journal::write(stage.path(), name, &value)?;
        }
        journal::publish_dir(stage, &target)?;
        Self::read(paths)
    }

    pub(crate) fn read(paths: &Paths) -> io::Result<Self> {
        let dir = paths.state.join("core/recovery");
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let field = |name: &str| read_line(&dir.join(name));
        let owner = field("operation-id")?;
        let pid = field("worker-pid")?;
        let had_binary = bool_field(&dir, "had-binary")?;
        let running = bool_field(&dir, "was-running")?;
        if !valid_id(&owner)
            || pid.is_empty()
            || !pid.bytes().all(|b| b.is_ascii_digit())
            || (running && !had_binary)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mutation = valid_marker(&dir, "mutation-intent", &owner)?;
        let committed = valid_marker(&dir, "committed", &owner)?;
        let rollback_intent = valid_marker(&dir, "rollback-intent", &owner)?;
        let had_rollback = if exists(&dir.join("had-rollback"))? {
            Some(bool_field(&dir, "had-rollback")?)
        } else {
            None
        };
        if ((committed || rollback_intent) && !mutation)
            || (rollback_intent && (!had_binary || had_rollback.is_none()))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let restored = match field("restored") {
            Ok(id) if valid_id(&id) => Some(id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if field("operation-id")? != owner {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            dir,
            owner,
            pid,
            had_binary,
            running,
            mutation,
            committed,
            restored,
            rollback_intent,
            had_rollback,
        })
    }

    pub(crate) fn marker(&self, name: &str, id: &str) -> io::Result<()> {
        journal::write(&self.dir, name, id)
    }

    pub(crate) fn is_restored(&self) -> bool {
        self.restored.is_some()
    }

    pub(crate) fn mark_restored_if_needed(&self, id: &str) -> io::Result<()> {
        if self.restored.is_none() {
            self.marker("restored", id)?;
        }
        Ok(())
    }

    pub(crate) fn previous(&self) -> PathBuf {
        self.dir.join("previous")
    }

    pub(crate) fn verify_recovery_copies(&self) -> io::Result<()> {
        if self.had_binary {
            verify_digest(
                &self.dir,
                "previous",
                &self.previous(),
                self.had_rollback.is_some(),
            )?;
        }
        if self.rollback_intent && self.had_rollback == Some(true) {
            verify_digest(
                &self.dir,
                "rollback-previous",
                &self.dir.join("rollback-previous"),
                true,
            )?;
        }
        Ok(())
    }

    pub(crate) fn publish_rollback(&self, paths: &Paths) -> io::Result<()> {
        if self.had_binary {
            let staging = self.slot_staging(paths);
            remove_stage(&staging)?;
            link_or_copy(&self.previous(), &staging)?;
            let staged = read_regular(&staging)?;
            staged.set_permissions(Permissions::from_mode(0o700))?;
            staged.sync_all()?;
            self.marker("rollback-intent", &self.owner)?;
            replace(&staging, &slot_path(paths))?;
        }
        Ok(())
    }

    pub(crate) fn restore_rollback(&self, paths: &Paths) -> io::Result<()> {
        if self.rollback_intent {
            if self.had_rollback == Some(true) {
                let staging = self.slot_staging(paths);
                remove_stage(&staging)?;
                link_or_copy(&self.dir.join("rollback-previous"), &staging)?;
                replace(&staging, &slot_path(paths))?;
            } else {
                crate::private_file::unlink(&slot_path(paths))?;
            }
        }
        Ok(())
    }

    pub(crate) fn stage_path(&self, paths: &Paths, kind: &str) -> PathBuf {
        let mut path = paths.binary.as_os_str().to_owned();
        path.push(format!(".{kind}.{}", self.pid));
        path.into()
    }

    fn slot_staging(&self, paths: &Paths) -> PathBuf {
        paths
            .state
            .join("core")
            .join(format!("spike.rollback.tmp.{}", self.pid))
    }

    pub(crate) fn cleanup(&self, paths: &Paths) -> io::Result<()> {
        for path in [
            self.stage_path(paths, "new"),
            self.stage_path(paths, "restore"),
            self.slot_staging(paths),
        ] {
            remove_stage(&path)?;
        }
        Ok(())
    }
}

pub(crate) fn assert_distinct_binary(paths: &Paths) -> io::Result<()> {
    let binary = &paths.binary;
    let parent = binary.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let basename = binary.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let target = fs::canonicalize(parent)?.join(basename);
    let coordinator = fs::canonicalize(std::env::current_exe()?)?;
    if target == coordinator || fs::symlink_metadata(binary).is_ok_and(|meta| !meta.is_file()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

pub(crate) fn slot_path(paths: &Paths) -> PathBuf {
    paths.state.join("core/spike.rollback")
}

pub(crate) fn replace(source: &Path, target: &Path) -> io::Result<()> {
    if exists(target)? && !fs::symlink_metadata(target)?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::rename(source, target)?;
    File::open(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

fn backup_installed(source: &Path, target: &Path) -> io::Result<()> {
    let file = read_regular(source)?;
    // The journal directory is owner-only. Keep the currently installed
    // inode untouched until replacement, then restrict the rollback slot.
    // An inode that already has other names is copied instead.
    if file.metadata()?.nlink() == 1 && fs::hard_link(source, target).is_ok() {
        file.sync_all()?;
        File::open(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
    } else {
        copy_from(file, target, 0o700)
    }
}

fn link_or_copy(source: &Path, target: &Path) -> io::Result<()> {
    let file = read_regular(source)?;
    if fs::hard_link(source, target).is_ok() {
        file.sync_all()?;
        File::open(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
    } else {
        copy_from(file, target, 0o700)
    }
}

pub(crate) fn stage_copy(source: &Path, staging: &Path, mode: u32) -> io::Result<()> {
    copy_from(read_regular(source)?, staging, mode)
}

fn copy_from(mut input: File, staging: &Path, mode: u32) -> io::Result<()> {
    // The known staging name belongs to the retained worker. Recovery can
    // remove it after a kill during the copy without searching for temp files.
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staging)?;
    io::copy(&mut input, &mut output)?;
    output.set_permissions(Permissions::from_mode(mode))?;
    output.sync_all()?;
    Ok(())
}

fn pin_digest(dir: &Path, name: &str, source: &Path) -> io::Result<()> {
    journal::write(
        dir,
        &format!("{name}-sha256"),
        &crate::digest::sha256(read_regular(source)?)?,
    )
}

fn verify_digest(dir: &Path, name: &str, source: &Path, required: bool) -> io::Result<()> {
    let source = read_regular(source)?;
    match read_line(&dir.join(format!("{name}-sha256"))) {
        Ok(digest) if crate::snapshot::valid_digest(&digest) => {
            if crate::digest::sha256(source)? == digest {
                Ok(())
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required => Ok(()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn remove_stage(path: &Path) -> io::Result<()> {
    if exists(path)? && fs::symlink_metadata(path)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    remove(path)
}
