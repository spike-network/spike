use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::configuration::{IoMessage, Session};
use crate::core_journal::{self, CoreJournal, assert_distinct_binary, slot_path};
use crate::journal::{self, exists};
use crate::lease::read_regular;
use crate::operation::{Record, ResultState};
use crate::system::{flag, value};
use crate::updates::Product;
use crate::{proof, release, snapshot};

pub(crate) fn run(session: &mut Session<'_>, action: &str, argument: &str) -> Result<(), String> {
    let paths = session.paths();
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
    crate::subscription::replay(session, "")?;
    let (candidate, version) = if action == "core-rollback" {
        rollback_candidate(session)?
    } else if let Some(version) = argument.strip_prefix("prepared:") {
        let candidate = Product::Core.verified(paths, version)?;
        let actual = release::checked_version(&candidate, "spike", version)
            .message("The prepared update is missing or invalid")?;
        (candidate, actual)
    } else {
        if action == "core-prepare" {
            Product::Core
                .clear(paths)
                .message("The prepared update is missing or invalid")?;
        }
        release::download(session, argument)?
    };

    let preflight_error = if action != "core-rollback" {
        "Candidate Core preflight failed; the runtime was not changed"
    } else {
        "Rollback Core preflight failed; the runtime was not changed"
    };
    let running = session.has_running_pids().message(preflight_error)?;
    session.progress(
        "validating_core",
        "Validating the active configuration with the candidate Core",
    )?;
    let (candidate_profile, input) = profile(session, running)?;
    if !supports_control(&candidate, action == "core-rollback") {
        eprintln!("Core does not support the required management API");
        return Err(preflight_error.into());
    }
    session
        .check_profile_at(
            &candidate_profile,
            flag(&value("compat_strict", Some(&input), "0")),
            Some(&candidate),
        )
        .and_then(|()| session.plan_profile_at(&candidate_profile, Some(&input), Some(&candidate)))
        .message(preflight_error)?;
    check_interrupted()?;
    if action == "core-prepare" {
        return Product::Core.save(session, argument, &candidate);
    }
    let journal =
        CoreJournal::prepare(paths, session.operation_id(), running).message(preflight_error)?;
    let result = activate(session, &journal, &candidate, &candidate_profile, &input);
    if let Err(error) = result {
        return recover_activation_failure(session, &error);
    }
    let _ = Product::Core.clear(paths);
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
    let slot = slot_path(session.paths());
    match read_regular(&slot) {
        Ok(_) => {}
        Err(_) => return Err("No rollback Core is available".into()),
    }
    let version = release::binary_version(&slot).message("The rollback Core is not executable")?;
    crate::private_file::sibling_write(
        &session.work_path("rollback-version.txt"),
        format!("{version}\n").as_bytes(),
    )
    .message("Recording the rollback Core version failed")?;
    // The lifecycle lease pins the persistent slot until activation publishes it.
    Ok((slot, version))
}

fn profile(session: &mut Session<'_>, running: bool) -> Result<(PathBuf, PathBuf), String> {
    let uci = session.baseline_path("active.uci");
    let effective = session.baseline_path(snapshot::EFFECTIVE);
    if uci.is_file() && effective.is_file() {
        let live = session.paths().etc.join(crate::check_root::EFFECTIVE);
        let open_digest = |path: &Path| read_regular(path).and_then(crate::digest::sha256);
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
    let candidate = session.work_path("core-candidate.conf");
    session
        .render_profile_at(Some(&input), &candidate)
        .message(
            "Preparing the candidate configuration failed; no runtime transition was started",
        )?;
    Ok((candidate, input))
}

fn supports_control(binary: &Path, rollback: bool) -> bool {
    Command::new(binary)
        .arg("api-info")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| serde_json::from_slice::<Value>(&out.stdout).ok())
        .is_some_and(|info| {
            // Permit legacy rollback slots that predate version reporting.
            let legacy = rollback
                && info.get("api_version").is_none()
                && info.get("minimum_supported_api_version").is_none();
            if !legacy
                && (info["ok"] != true
                    || info["minimum_supported_api_version"].as_u64() != Some(1)
                    || info["api_version"].as_u64().is_none_or(|v| v < 1))
            {
                return false;
            }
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
    let paths = session.paths();
    check_interrupted()?;
    journal
        .marker("mutation-intent", &journal.owner)
        .message("Recording Core mutation intent failed")?;
    if journal.running {
        session.begin_action_phase(
            "restart",
            "stopping_for_preflight",
            "Stopping Spike before Core host preflight",
        )?;
        session
            .core_service("stop")
            .and_then(|()| session.wait_stopped())
            .message("Spike could not be stopped for Core host preflight")?;
    }
    session.progress(
        "checking_host",
        "Checking host prerequisites with the candidate Core",
    )?;
    session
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
            .core_service("start")
            .message("Candidate Core could not start")?;
        session.progress("waiting_ready", "Waiting for the candidate Core readiness")?;
        session.wait_ready(None)?;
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
    let journal =
        CoreJournal::read(session.paths()).message("Core recovery data could not be validated")?;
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
    let _ = session.begin_action_phase(
        "restart",
        "rolling_back",
        "Restoring the previous Core and runtime",
    );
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
    session.begin_action_phase(
        "restart",
        "rolling_back",
        "Recovering the interrupted Core transition",
    )?;
    let journal = CoreJournal::read(session.paths());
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
    let paths = session.paths();
    journal.cleanup(paths)?;
    if journal.committed || journal.is_restored() || !journal.mutation {
        journal.mark_restored_if_needed(session.operation_id())?;
        return Ok(true);
    }
    journal.verify_recovery_copies()?;
    session.core_service("stop")?;
    session.core_wait_stopped()?;
    if journal.had_binary {
        let staging = journal.stage_path(paths, "restore");
        core_journal::stage_copy(&journal.previous(), &staging, 0o755)?;
        core_journal::replace(&staging, &paths.binary)?;
    } else {
        crate::private_file::unlink(&paths.binary)?;
    }
    journal.restore_rollback(paths)?;
    // A failed service restart must not leave an already restored binary
    // blocked behind a pending Core journal.
    let ready = !journal.running
        || (session.core_service("start").is_ok() && session.core_wait_ready().is_ok());
    journal.marker("restored", session.operation_id())?;
    journal.cleanup(paths)?;
    Ok(ready)
}

fn start_requested(session: &mut Session<'_>) -> Result<(), String> {
    let should_start = std::env::var("SPIKE_CORE_RECOVERY_START").is_ok_and(|value| value == "1");
    if should_start
        && fs::metadata(&session.paths().binary)
            .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
        && !session
            .has_running_pids()
            .message("Reading the running state failed")?
    {
        session.progress("restarting", "Starting Spike after Core recovery")?;
        session
            .core_service("start")
            .message("Spike could not start after Core recovery")?;
        session.core_wait_ready()?;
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
    let paths = session.paths();
    let journal = CoreJournal::read(paths).message("Core recovery data could not be validated")?;
    global_sync().message("Confirming the Core transition failed; recovery data was retained")?;
    if journal.owner != session.operation_id() {
        let state = paths.operations().join(&journal.owner).join("state.json");
        if exists(&state).message("Reading the previous Core outcome failed")? {
            let mut previous: Record = crate::query::project(paths, &journal.owner)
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
    session.finish_with_action(taken, phase, result, message);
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
        .cleanup(session.paths())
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
    if crate::signal::interrupted() {
        Err("The apply worker exited unexpectedly".into())
    } else {
        Ok(())
    }
}
