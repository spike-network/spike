use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::configuration::{IoMessage, Session};
use crate::journal::{self, bool_field, exists, valid_marker};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, epoch, valid_id};
use crate::{host, proof};

pub(crate) struct Journal {
    pub(crate) dir: PathBuf,
    owner: String,
    pub(crate) target: PathBuf,
    pub(crate) had: bool,
    runtime: bool,
    running: bool,
    legacy: bool,
    mutation: bool,
    committed: bool,
    restored: Option<String>,
}

impl Journal {
    pub(crate) fn prepare(session: &Session<'_>, name: &str, runtime: bool) -> io::Result<Self> {
        let paths = session.host.paths;
        let root = paths.etc.join("profiles");
        if !fs::symlink_metadata(&root)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let target = root.join(name);
        let dir = paths.state.join("profile-recovery");
        if exists(&dir)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let stage = journal::staging(&paths.state)?;
        let had = exists(&target)?;
        if had {
            journal::copy(&target, &stage.path().join("previous.conf"), 0o600)?;
        }
        let running = !session.host.pids()?.is_empty();
        for (name, value) in [
            ("version", "2".into()),
            ("operation-id", session.record.operation_id.clone()),
            ("profile-name", name.into()),
            ("profile-root", root.to_string_lossy().into_owned()),
            ("had-profile", u8::from(had).to_string()),
            ("runtime", u8::from(runtime).to_string()),
            ("was-running", u8::from(running).to_string()),
        ] {
            journal::write(stage.path(), name, &value)?;
        }
        if let Some(input) = &session.frozen {
            journal::copy(input, &stage.path().join("candidate.uci"), 0o600)?;
        }
        journal::publish_dir(stage, &dir)?;
        Self::read(paths)
    }

    fn read(paths: &Paths) -> io::Result<Self> {
        let dir = paths.state.join("profile-recovery");
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let legacy = journal::version(&dir)? == 1;
        let owner = read_line(&dir.join("operation-id"))?;
        let name = read_line(&dir.join("profile-name"))?;
        let root = paths.etc.join("profiles");
        if !valid_id(&owner)
            || !valid_name(&name)
            || Path::new(&read_line(&dir.join("profile-root"))?) != root
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let had = bool_field(&dir, "had-profile")?;
        if had {
            read_regular(&dir.join("previous.conf"))?;
        }
        let mutation = valid_marker(&dir, "mutation-intent", &owner)?;
        let committed = valid_marker(&dir, "committed", &owner)?;
        let restored = match read_line(&dir.join("restored")) {
            Ok(value) if valid_id(&value) => Some(value),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if (committed || restored.is_some()) && !mutation {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let runtime = bool_field(&dir, "runtime")?;
        let running = bool_field(&dir, "was-running")?;
        Ok(Self {
            dir,
            owner,
            target: root.join(name),
            had,
            runtime,
            running,
            legacy,
            mutation,
            committed,
            restored,
        })
    }

    pub(crate) fn restore(&self) -> io::Result<()> {
        if !self
            .target
            .parent()
            .is_some_and(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.had {
            journal::copy(&self.dir.join("previous.conf"), &self.target, 0o640)
        } else {
            crate::private_file::unlink(&self.target)
        }
    }

    pub(crate) fn mark(&self, name: &str, id: &str) -> io::Result<()> {
        journal::write(&self.dir, name, id)
    }
}

pub(crate) fn mutate(session: &mut Session<'_>, name: &str, deleting: bool) -> Result<(), String> {
    if !valid_name(name) {
        return Err("invalid Profile name".into());
    }
    let input = session.freeze(&[])?;
    let active = host::value("profile", Some(&input), "example.conf") == name;
    if deleting && active {
        return Err("The active Profile cannot be deleted".into());
    }
    let source = session.host.dir.join("input.conf");
    let mut payload = Vec::new();
    if !deleting {
        session.progress("awaiting_input", "Waiting for staged Profile content")?;
        await_input(session.host.dir).message("Profile staging did not complete")?;
        read_regular(&source)
            .and_then(|file| file.take(2_097_153).read_to_end(&mut payload))
            .message("Profile staging did not complete")?;
        if payload.len() > 2_097_152 {
            return Err("Profile exceeds the 2 MiB limit".into());
        }
        session.progress("validating", "Validating staged Profile content")?;
        let checked = session.host.dir.join("profile-checked.conf");
        crate::private_file::sibling_write(&checked, &payload)
            .message("Reading staged Profile content failed")?;
        session
            .host
            .check(&checked, false)
            .message("Profile validation failed")?;
    } else {
        match read_regular(&session.host.paths.etc.join("profiles").join(name)) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err("Profile was not found".into());
            }
            Err(error) => return Err(format!("Profile could not be read: {}", error.kind())),
        }
    }
    let journal =
        Journal::prepare(session, name, active).message("Preparing Profile recovery failed")?;
    journal
        .mark("mutation-intent", &journal.owner)
        .message("Recording Profile mutation intent failed")?;
    let result = if deleting {
        crate::private_file::unlink(&journal.target)
    } else {
        crate::private_file::durable_write(&journal.target, &payload, 0o640)
    };
    if result.is_err() {
        return undo_file(session, &journal, "The Profile file could not be changed");
    }
    if active {
        if let Err(error) = session.apply("apply", Some(&journal)) {
            if proof::committed_snapshot(session.host.paths, &journal.owner).is_some() {
                return Err(error);
            }
            // Stage failures before the configuration transaction still own the
            // Profile mutation and must restore its preimage.
            if session.record.action_taken == "none" {
                return undo_file(session, &journal, &error);
            }
            return Err(error);
        }
        if !matches!(session.record.phase.as_str(), "committed" | "rolled_back") {
            return Ok(());
        }
    } else {
        if crate::signal::interrupted() {
            return undo_file(session, &journal, "The Profile worker exited before commit");
        }
        journal
            .mark("committed", &journal.owner)
            .message("Recording the Profile outcome failed")?;
        session.terminal(
            "committed",
            ResultState::Succeeded,
            if deleting {
                "Profile was deleted"
            } else {
                "Profile was saved without changing the active runtime"
            },
        );
    }
    session
        .write_terminal()
        .message("Recording the Profile outcome failed")?;
    journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")
}

pub(crate) fn undo_file(
    session: &mut Session<'_>,
    journal: &Journal,
    message: &str,
) -> Result<(), String> {
    if journal
        .restore()
        .and_then(|()| journal.mark("restored", &journal.owner))
        .is_ok()
    {
        session.terminal(
            "rolled_back",
            ResultState::Failed,
            &format!("{message}; the previous Profile was restored"),
        );
        session
            .write_terminal()
            .message("Recording the Profile outcome failed")?;
        journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")
    } else {
        session.terminal(
            "rollback_failed",
            ResultState::Failed,
            &format!("{message}; Profile rollback failed"),
        );
        Ok(())
    }
}

pub(crate) fn recover(session: &mut Session<'_>) -> Result<(), String> {
    let journal = Journal::read(session.host.paths)
        .message("Profile recovery data could not be validated")?;
    let commit = proof::committed_snapshot(session.host.paths, &journal.owner).filter(|record| {
        matches!(
            record.action.as_str(),
            "profile-write" | "subscription" | "subscription-rollback"
        )
    });
    let subscription = commit
        .as_ref()
        .is_some_and(|record| record.action.starts_with("subscription"));
    let needs_restore =
        journal.mutation && !journal.committed && commit.is_none() && journal.restored.is_none();
    if subscription || (needs_restore && journal.runtime) {
        session
            .load()
            .message("Reading the applied configuration failed")?;
    }
    if subscription {
        crate::subscription::replay(session, "")?;
    }
    if commit.is_some() {
        crate::snapshot::ensure_durable(session.host.paths)
            .message("Confirming the active snapshot failed; recovery data was retained")?;
    }
    let mut restored = journal.restored.clone();
    let mut took_action = false;
    if needs_restore {
        session.record.action_taken = "recover".into();
        session.progress(
            "recovering",
            "Restoring the previous Profile and applied runtime",
        )?;
        journal
            .restore()
            .message("Restoring the previous Profile failed")?;
        if journal.runtime {
            let baseline = session.baseline.clone();
            if journal.running {
                session.restore_files(&baseline, journal.legacy)?;
                session.restore_running(true)?;
            } else {
                session.restore_running(false)?;
                if baseline.join("active.uci").is_file() {
                    session.restore_files(&baseline, journal.legacy)?;
                }
            }
        }
        journal
            .mark("restored", &session.record.operation_id)
            .message("Recording Profile restoration failed")?;
        restored = Some(session.record.operation_id.clone());
        took_action = true;
    }
    let outcome =
        |id: &str, phase: &str, result: ResultState, message: &str, taken: Option<&str>| {
            persist_outcome(session.host.paths, id, phase, result, message, taken).message(
                "Profile recovery outcome could not be recorded; recovery data was retained",
            )
        };
    if let Some(commit) = &commit {
        outcome(
            &journal.owner,
            "committed",
            ResultState::Succeeded,
            "The active configuration was committed",
            Some(&commit.action_taken),
        )?;
    } else if journal.committed {
        outcome(
            &journal.owner,
            "committed",
            ResultState::Succeeded,
            "The Profile file change was committed",
            Some("none"),
        )?;
    } else if restored.is_some() {
        outcome(
            &journal.owner,
            "rolled_back",
            ResultState::Failed,
            "The previous Profile and runtime state were restored",
            None,
        )?;
    }
    if let Some(restored) = &restored
        && restored != &journal.owner
        && restored != &session.record.operation_id
    {
        outcome(
            restored,
            "committed",
            ResultState::Succeeded,
            "The previous Profile and runtime state were restored",
            Some("recover"),
        )?;
    }
    let message = if took_action {
        "The previous Profile and runtime state were restored"
    } else {
        "The Profile transition was already settled"
    };
    let taken = if took_action { "recover" } else { "none" };
    outcome(
        &session.record.operation_id,
        "committed",
        ResultState::Succeeded,
        message,
        Some(taken),
    )?;
    session.record.action_taken = taken.into();
    session.terminal("committed", ResultState::Succeeded, message);
    session
        .write_terminal()
        .message("Recording the Profile outcome failed")?;
    journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")
}

pub(crate) fn persist_outcome(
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

fn await_input(dir: &Path) -> io::Result<()> {
    for _ in 0..20 {
        if exists(&dir.join("input.error"))? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if dir.join("input.ready").is_file() && dir.join("input.conf").is_file() {
            return Ok(());
        }
        host::wait_tick()?;
    }
    Err(io::ErrorKind::TimedOut.into())
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.ends_with(".conf")
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.ends_with(".conf.conf")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
