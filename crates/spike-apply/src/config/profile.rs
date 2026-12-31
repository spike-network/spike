use std::io::{self, Read};

use crate::configuration::{IoMessage, Session};
use crate::journal::{self, exists};
use crate::lease::read_regular;
use crate::operation::ResultState;
use crate::{proof, system};

pub(crate) fn mutate(session: &mut Session<'_>, name: &str, deleting: bool) -> Result<(), String> {
    if !journal::valid_profile_name(name) {
        return Err("invalid Profile name".into());
    }
    let input = session.freeze(&[])?;
    let active = system::value("profile", Some(&input), "example.conf") == name;
    if deleting && active {
        return Err("The active Profile cannot be deleted".into());
    }
    let source = session.work_path("input.conf");
    let mut payload = Vec::new();
    if !deleting {
        session.progress("awaiting_input", "Waiting for staged Profile content")?;
        await_input(session).message("Profile staging did not complete")?;
        read_regular(&source)
            .and_then(|file| file.take(2_097_153).read_to_end(&mut payload))
            .message("Profile staging did not complete")?;
        if payload.len() > 2_097_152 {
            return Err("Profile exceeds the 2 MiB limit".into());
        }
        session.progress("validating", "Validating staged Profile content")?;
        let checked = session.work_path("profile-checked.conf");
        crate::private_file::sibling_write(&checked, &payload)
            .message("Reading staged Profile content failed")?;
        session
            .check_profile(&checked, false)
            .message("Profile validation failed")?;
    } else {
        match read_regular(&session.paths().etc.join("profiles").join(name)) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err("Profile was not found".into());
            }
            Err(error) => return Err(format!("Profile could not be read: {}", error.kind())),
        }
    }
    let journal = session
        .prepare_profile(name, active)
        .message("Preparing Profile recovery failed")?;
    let creating = session.action() == "profile-create";
    if creating && journal.had {
        journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")?;
        return Err("The Profile already exists".into());
    }
    journal
        .mark("mutation-intent", &journal.owner)
        .message("Recording Profile mutation intent failed")?;
    let result = if deleting {
        crate::private_file::unlink(&journal.target)
    } else if creating {
        // Never undo a failed no-clobber install by unlinking another writer's file.
        if let Err(error) =
            crate::private_file::create_new(&journal.target, payload.as_slice(), 0o640)
        {
            journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")?;
            return Err(if error.kind() == io::ErrorKind::AlreadyExists {
                "The Profile already exists"
            } else {
                "The Profile file could not be created"
            }
            .into());
        }
        std::fs::File::open(session.paths().etc.join("profiles")).and_then(|dir| dir.sync_all())
    } else {
        crate::private_file::durable_write(&journal.target, &payload, 0o640)
    };
    if result.is_err() {
        return session.undo_profile(&journal, "The Profile file could not be changed");
    }
    if active {
        if let Err(error) = session.apply("apply", Some(&journal)) {
            if proof::committed_snapshot(session.paths(), &journal.owner).is_some() {
                return Err(error);
            }
            // Stage failures before the configuration transaction still own the
            // Profile mutation and must restore its preimage.
            if session.took_no_action() {
                return session.undo_profile(&journal, &error);
            }
            return Err(error);
        }
        if !session.is_settled() {
            return Ok(());
        }
    } else {
        if crate::signal::interrupted() {
            return session.undo_profile(&journal, "The Profile worker exited before commit");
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

pub(crate) fn recover(session: &mut Session<'_>) -> Result<(), String> {
    let journal = journal::Profile::read(session.paths())
        .message("Profile recovery data could not be validated")?;
    let commit = proof::committed_snapshot(session.paths(), &journal.owner).filter(|record| {
        matches!(
            record.action.as_str(),
            "profile-write" | "profile-create" | "subscription" | "subscription-rollback"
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
        crate::snapshot::ensure_durable(session.paths())
            .message("Confirming the active snapshot failed; recovery data was retained")?;
    }
    let mut restored = journal.restored.clone();
    let mut took_action = false;
    if needs_restore {
        session.begin_action_phase(
            "recover",
            "recovering",
            "Restoring the previous Profile and applied runtime",
        )?;
        journal
            .restore()
            .message("Restoring the previous Profile failed")?;
        if journal.runtime {
            session.restore_profile_runtime(journal.running, journal.legacy)?;
        }
        journal
            .mark("restored", session.operation_id())
            .message("Recording Profile restoration failed")?;
        restored = Some(session.operation_id().to_owned());
        took_action = true;
    }
    let outcome =
        |id: &str, phase: &str, result: ResultState, message: &str, taken: Option<&str>| {
            crate::outcome::persist(session.paths(), id, phase, result, message, taken).message(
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
        && restored != session.operation_id()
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
        session.operation_id(),
        "committed",
        ResultState::Succeeded,
        message,
        Some(taken),
    )?;
    session.finish_with_action(taken, "committed", ResultState::Succeeded, message);
    session
        .write_terminal()
        .message("Recording the Profile outcome failed")?;
    journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")
}

fn await_input(session: &Session<'_>) -> io::Result<()> {
    for _ in 0..20 {
        if exists(&session.work_path("input.error"))? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if session.work_path("input.ready").is_file() && session.work_path("input.conf").is_file() {
            return Ok(());
        }
        system::wait_tick()?;
    }
    Err(io::ErrorKind::TimedOut.into())
}
