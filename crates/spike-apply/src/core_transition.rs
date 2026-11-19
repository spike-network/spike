use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::configuration::{IoMessage, Session};
use crate::core_journal::{self, CoreJournal, assert_distinct_binary, slot_path};
use crate::host::{flag, value};
use crate::journal::{self, exists};
use crate::lease::read_regular;
use crate::operation::{Record, ResultState};
use crate::{proof, publication, release, snapshot, worker};

pub(crate) fn run(session: &mut Session<'_>, action: &str, argument: &str) -> Result<(), String> {
    let paths = session.host.paths;
    assert_distinct_binary(paths).message("The Core executable path could not be used")?;
    journal::discard_staging(&paths.state.join("core"))
        .message("Cleaning up abandoned Core staging failed")?;
    if exists(&paths.state.join("core/recovery")).message("Reading Core recovery failed")? {
        if action == "core-rollback" {
            return recover(session);
        }
        return Err("An interrupted Core transition requires Core rollback first".into());
    }
    session
        .load()
        .message("Reading the applied configuration failed")?;
    if proof::pending_subscription(paths, &session.baseline)
        .message("Pending subscription state could not be read; no new transition was started")?
    {
        return Err(
            "Pending subscription state finalization failed; no new transition was started".into(),
        );
    }
    let (candidate, version) = if action == "core-install" {
        release::download(session, argument)?
    } else {
        rollback_candidate(session)?
    };

    let preflight_error = if action == "core-install" {
        "Candidate Core preflight failed; the runtime was not changed"
    } else {
        "Rollback Core preflight failed; the runtime was not changed"
    };
    let running = !session.host.pids().message(preflight_error)?.is_empty();
    session.progress(
        "validating_core",
        "Validating the active configuration with the candidate Core",
    )?;
    let (candidate_profile, input) = profile(session, running)?;
    if !supports_control(&candidate) {
        eprintln!("Core lacks managed local client configuration support");
        return Err(preflight_error.into());
    }
    session
        .host
        .check_at(
            &candidate_profile,
            flag(&value("compat_strict", Some(&input), "0")),
            Some(&candidate),
        )
        .and_then(|()| {
            session
                .host
                .plan_at(&candidate_profile, Some(&input), Some(&candidate))
        })
        .message(preflight_error)?;
    check_interrupted()?;
    let journal = CoreJournal::prepare(paths, &session.record.operation_id, running)
        .message(preflight_error)?;
    let result = activate(session, &journal, &candidate, &candidate_profile, &input);
    if let Err(error) = result {
        return recover_activation_failure(session, &error);
    }
    let message = if action == "core-install" {
        "Core installed successfully"
    } else {
        "Core rolled back successfully"
    };
    finish(
        session,
        "committed",
        ResultState::Succeeded,
        &format!("{message}: {version}"),
        if running { "restart" } else { "none" },
    )
}

fn rollback_candidate(session: &Session<'_>) -> Result<(PathBuf, String), String> {
    let slot = slot_path(session.host.paths);
    match read_regular(&slot) {
        Ok(_) => {}
        Err(_) => return Err("No rollback Core is available".into()),
    }
    let version = release::binary_version(&slot).message("The rollback Core is not executable")?;
    crate::private_file::sibling_write(
        &session.host.dir.join("rollback-version.txt"),
        format!("{version}\n").as_bytes(),
    )
    .message("Recording the rollback Core version failed")?;
    // The lifecycle lease pins the persistent slot until activation publishes it.
    Ok((slot, version))
}

fn profile(session: &mut Session<'_>, running: bool) -> Result<(PathBuf, PathBuf), String> {
    let uci = session.baseline.join("active.uci");
    let effective = session.baseline.join(snapshot::EFFECTIVE);
    if uci.is_file() && effective.is_file() {
        let live = session.host.paths.etc.join("effective.conf");
        let open_digest = |path: &Path| read_regular(path).and_then(proof::sha256);
        let matches = open_digest(&effective)
            .and_then(|applied| open_digest(&live).map(|actual| actual == applied));
        if !matches.unwrap_or(false) {
            return Err("The live Profile does not match the applied snapshot; restore the applied configuration before updating Core".into());
        }
        return Ok((live, uci));
    }
    if running {
        return Err("The running service has no complete applied snapshot; apply a valid configuration before updating Core".into());
    }
    let input = session.freeze(&[])?;
    let candidate = session.host.dir.join("core-candidate.conf");
    session.host.render_at(Some(&input), &candidate).message(
        "Preparing the candidate configuration failed; no runtime transition was started",
    )?;
    Ok((candidate, input))
}

fn supports_control(binary: &Path) -> bool {
    Command::new(binary)
        .arg("api-info")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| serde_json::from_slice::<Value>(&out.stdout).ok())
        .is_some_and(|info| {
            let features = &info["features"];
            ["local_client_config", "runtime_precondition"]
                .iter()
                .all(|key| features[key] == 1 || features[key] == "1")
        })
}

fn activate(
    session: &mut Session<'_>,
    journal: &CoreJournal,
    binary: &Path,
    candidate: &Path,
    input: &Path,
) -> Result<(), String> {
    let paths = session.host.paths;
    check_interrupted()?;
    journal
        .marker("mutation-intent", &journal.owner)
        .message("Recording Core mutation intent failed")?;
    if journal.running {
        session.record.action_taken = "restart".into();
        session.progress(
            "stopping_for_preflight",
            "Stopping Spike before Core host preflight",
        )?;
        session
            .host
            .core_service("stop")
            .and_then(|()| session.host.wait_stopped())
            .message("Spike could not be stopped for Core host preflight")?;
    }
    session.progress(
        "checking_host",
        "Checking host prerequisites with the candidate Core",
    )?;
    session
        .host
        .doctor_at(candidate, Some(input), Some(binary))
        .message("Candidate Core host preflight failed")?;

    check_interrupted()?;
    let next = journal.stage_path(paths, "new");
    core_journal::stage_copy(binary, &next, 0o755).message("Candidate Core could not be staged")?;
    global_sync().message("Candidate Core could not be prepared")?;
    check_interrupted()?;
    core_journal::replace(&next, &paths.binary).message("Candidate Core could not be installed")?;
    if journal.running {
        session.progress("restarting", "Starting Spike with the candidate Core")?;
        session
            .host
            .core_service("start")
            .message("Candidate Core could not start")?;
        session.progress("waiting_ready", "Waiting for the candidate Core readiness")?;
        session.host.wait_ready(None)?;
    }
    check_interrupted()?;
    journal
        .publish_rollback(paths)
        .message("Recording the rollback Core failed")?;
    check_interrupted()?;
    journal
        .marker("committed", &journal.owner)
        .message("Recording the Core commit failed")
}

fn recover_activation_failure(session: &mut Session<'_>, message: &str) -> Result<(), String> {
    let journal = CoreJournal::read(session.host.paths)
        .message("Core recovery data could not be validated")?;
    if journal.committed {
        let taken = if journal.running { "restart" } else { "none" };
        return finish(
            session,
            "committed",
            ResultState::Succeeded,
            "The Core transition completed",
            taken,
        );
    }
    if !journal.mutation {
        session.terminal("failed", ResultState::Failed, message);
        session
            .write_terminal()
            .message("Recording the Core outcome failed")?;
        return cleanup(session, &journal);
    }
    session.record.action_taken = "restart".into();
    let _ = session.progress("rolling_back", "Restoring the previous Core and runtime");
    match restore(session, &journal) {
        Ok(ready) => {
            let suffix = if ready {
                "the previous Core was restored"
            } else {
                "the previous Core was restored, but Spike did not become ready"
            };
            finish(
                session,
                "rolled_back",
                ResultState::Failed,
                &format!("{message}; {suffix}"),
                "restart",
            )
        }
        Err(error) => {
            eprintln!("Core rollback failed: {error}");
            session.terminal(
                "rollback_failed",
                ResultState::Failed,
                &format!("{message}; Core rollback failed"),
            );
            Ok(())
        }
    }
}

fn recover(session: &mut Session<'_>) -> Result<(), String> {
    session.record.action_taken = "restart".into();
    session.progress("rolling_back", "Recovering the interrupted Core transition")?;
    let journal = CoreJournal::read(session.host.paths);
    match journal.and_then(|journal| restore(session, &journal)) {
        Ok(false) => finish(
            session,
            "failed",
            ResultState::Failed,
            "The previous Core was restored, but Spike did not become ready",
            "restart",
        ),
        Ok(true) => {
            if start_requested(session).is_ok() {
                finish(
                    session,
                    "committed",
                    ResultState::Succeeded,
                    "The interrupted Core transition was recovered",
                    "restart",
                )
            } else {
                finish(
                    session,
                    "failed",
                    ResultState::Failed,
                    "The interrupted Core transition was recovered, but Spike did not start",
                    "restart",
                )
            }
        }
        Err(error) => {
            eprintln!("Core recovery failed: {error}");
            session.terminal(
                "rollback_failed",
                ResultState::Failed,
                "Core recovery failed; its recovery copy was retained",
            );
            Ok(())
        }
    }
}

fn restore(session: &Session<'_>, journal: &CoreJournal) -> io::Result<bool> {
    let paths = session.host.paths;
    journal.cleanup(paths)?;
    if journal.committed || journal.restored.is_some() || !journal.mutation {
        if journal.restored.is_none() {
            journal.marker("restored", &session.record.operation_id)?;
        }
        return Ok(true);
    }
    journal.verify_recovery_copies()?;
    session.host.core_service("stop")?;
    session.host.core_wait_stopped()?;
    if journal.had_binary {
        let staging = journal.stage_path(paths, "restore");
        core_journal::stage_copy(&journal.previous(), &staging, 0o755)?;
        core_journal::replace(&staging, &paths.binary)?;
    } else {
        publication::unlink(&paths.binary)?;
    }
    journal.restore_rollback(paths)?;
    // A failed service restart must not leave an already restored binary
    // blocked behind a pending Core journal.
    let ready = !journal.running
        || (session.host.core_service("start").is_ok() && session.host.core_wait_ready().is_ok());
    journal.marker("restored", &session.record.operation_id)?;
    journal.cleanup(paths)?;
    Ok(ready)
}

fn start_requested(session: &mut Session<'_>) -> Result<(), String> {
    let should_start = std::env::var("SPIKE_CORE_RECOVERY_START").is_ok_and(|value| value == "1");
    if should_start
        && fs::metadata(&session.host.paths.binary)
            .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
        && session
            .host
            .pids()
            .message("Reading the running state failed")?
            .is_empty()
    {
        session.progress("restarting", "Starting Spike after Core recovery")?;
        session
            .host
            .core_service("start")
            .message("Spike could not start after Core recovery")?;
        session.host.core_wait_ready()?;
    }
    Ok(())
}

fn finish(
    session: &mut Session<'_>,
    phase: &str,
    result: ResultState,
    message: &str,
    taken: &str,
) -> Result<(), String> {
    let paths = session.host.paths;
    let journal = CoreJournal::read(paths).message("Core recovery data could not be validated")?;
    global_sync().message("Confirming the Core transition failed; recovery data was retained")?;
    if journal.owner != session.record.operation_id {
        let state = paths.operations().join(&journal.owner).join("state.json");
        if exists(&state).message("Reading the previous Core outcome failed")? {
            let mut previous: Record = paths
                .project(&journal.owner)
                .message("Reading the previous Core outcome failed")?;
            if journal.committed && previous.result != ResultState::Succeeded {
                previous = proof::core_outcome(paths, &previous)
                    .ok_or("The previous Core outcome could not be confirmed")?;
            }
            if !matches!(
                previous.result,
                ResultState::Succeeded | ResultState::Failed
            ) {
                return Err("The previous Core outcome could not be confirmed".into());
            }
            previous
                .write(&state)
                .message("Recording the previous Core outcome failed")?;
        }
    }
    session.record.action_taken = taken.into();
    session.terminal(phase, result, message);
    session
        .write_terminal()
        .message("Recording the Core outcome failed")?;
    if let Err(error) = cleanup(session, &journal) {
        eprintln!("{error}");
    }
    Ok(())
}

fn cleanup(session: &Session<'_>, journal: &CoreJournal) -> Result<(), String> {
    journal
        .cleanup(session.host.paths)
        .and_then(|()| crate::journal::clear(&journal.dir))
        .message("Cleaning up Core recovery failed")
}

fn global_sync() -> io::Result<()> {
    if Command::new("sync").status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("Core filesystem sync failed"))
    }
}

fn check_interrupted() -> Result<(), String> {
    if worker::interrupted() {
        Err("The apply worker exited unexpectedly".into())
    } else {
        Ok(())
    }
}
