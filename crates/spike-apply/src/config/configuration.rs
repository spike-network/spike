use std::io;
use std::path::{Path, PathBuf};

use crate::journal::{self, Config};
use crate::lease::{read_line, read_regular};
use crate::operation::{Record, ResultState, epoch};
use crate::private_file::directory;
use crate::system::{self, Host, Identity, flag, value};
use crate::{proof, publication, snapshot, source};

pub(crate) struct Session<'a> {
    host: Host<'a>,
    record: &'a mut Record,
    baseline: PathBuf,
    pub(crate) frozen: Option<PathBuf>,
    subscription_commit: Option<PathBuf>,
    bound: Option<Identity>,
    enabled_pending: bool,
}

type Step<T> = Result<T, String>;

impl<'a> Session<'a> {
    pub(crate) fn new(host: Host<'a>, record: &'a mut Record) -> Self {
        let baseline = host.dir.join("active-baseline");
        Self {
            host,
            record,
            baseline,
            frozen: None,
            subscription_commit: None,
            bound: None,
            enabled_pending: false,
        }
    }

    pub(crate) fn paths(&self) -> &'a crate::operation::Paths {
        self.host.paths
    }

    pub(crate) fn work_path(&self, name: &str) -> PathBuf {
        self.host.dir.join(name)
    }

    pub(crate) fn baseline_path(&self, name: &str) -> PathBuf {
        if name.is_empty() {
            self.baseline.clone()
        } else {
            self.baseline.join(name)
        }
    }

    pub(crate) fn operation_id(&self) -> &str {
        &self.record.operation_id
    }

    pub(crate) fn action(&self) -> &str {
        &self.record.action
    }

    pub(crate) fn is_running(&self) -> bool {
        self.record.result == ResultState::Running
    }

    pub(crate) fn is_settled(&self) -> bool {
        matches!(self.record.phase.as_str(), "committed" | "rolled_back")
    }

    pub(crate) fn took_no_action(&self) -> bool {
        self.record.action_taken == "none"
    }

    pub(crate) fn begin_action_phase(
        &mut self,
        taken: &str,
        phase: &str,
        message: &str,
    ) -> Step<()> {
        self.record.action_taken = taken.into();
        self.progress(phase, message)
    }

    pub(crate) fn finish_with_action(
        &mut self,
        taken: &str,
        phase: &str,
        result: ResultState,
        message: &str,
    ) {
        self.record.action_taken = taken.into();
        self.terminal(phase, result, message);
    }

    pub(crate) fn mark_finishing(&mut self, message: &str) {
        self.record.phase = "finishing".into();
        self.record.result = ResultState::Running;
        self.record.message = message.into();
        self.record.updated_at = epoch();
        if let Err(error) = self.write_terminal() {
            eprintln!("Recording subscription finalization progress failed: {error}");
        }
    }

    pub(crate) fn has_running_pids(&self) -> io::Result<bool> {
        Ok(!self.host.pids()?.is_empty())
    }

    pub(crate) fn update_proxy(&self) -> io::Result<(std::net::SocketAddr, String)> {
        self.host.update_proxy()
    }

    pub(crate) fn check_profile(&self, path: &Path, strict: bool) -> io::Result<()> {
        self.host.check(path, strict)
    }

    pub(crate) fn check_profile_at(
        &self,
        path: &Path,
        strict: bool,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        self.host.check_at(path, strict, binary)
    }

    pub(crate) fn plan_profile_at(
        &self,
        path: &Path,
        input: Option<&Path>,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        self.host.plan_at(path, input, binary)
    }

    pub(crate) fn render_profile_at(&self, input: Option<&Path>, output: &Path) -> io::Result<()> {
        self.host.render_at(input, output)
    }

    pub(crate) fn doctor_at(
        &self,
        candidate: &Path,
        input: Option<&Path>,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        self.host.doctor_at(candidate, input, binary)
    }

    pub(crate) fn core_service(&self, verb: &str) -> io::Result<()> {
        self.host.core_service(verb)
    }

    pub(crate) fn restart_rpcd(&self, root: &Path) -> io::Result<()> {
        self.host.restart_rpcd(root)
    }

    pub(crate) fn wait_stopped(&self) -> io::Result<()> {
        self.host.wait_stopped()
    }

    pub(crate) fn wait_ready(&self, frozen: Option<&Path>) -> Step<()> {
        self.host.wait_ready(frozen)
    }

    pub(crate) fn core_wait_stopped(&self) -> io::Result<()> {
        self.host.core_wait_stopped()
    }

    pub(crate) fn core_wait_ready(&self) -> Step<()> {
        self.host.core_wait_ready()
    }

    pub(crate) fn set_subscription_result(&mut self, result: &str) {
        self.record.subscription_result = Some(result.into());
    }

    pub(crate) fn apply_with_subscription_commit(
        &mut self,
        commit_dir: PathBuf,
        profile: &journal::Profile,
    ) -> Step<()> {
        self.subscription_commit = Some(commit_dir);
        self.apply("apply", Some(profile))
    }

    pub(crate) fn restore_profile_runtime(&mut self, running: bool, legacy: bool) -> Step<()> {
        let baseline = self.baseline.clone();
        if running {
            self.restore_files(&baseline, legacy)?;
            self.restore_running(true, true)?;
        } else {
            self.restore_running(false, true)?;
            if baseline.join("active.uci").is_file() {
                self.restore_files(&baseline, legacy)?;
            }
        }
        Ok(())
    }

    pub(crate) fn load(&self) -> io::Result<()> {
        snapshot::load_baseline(self.host.paths, &self.baseline)
    }

    pub(crate) fn progress(&mut self, phase: &str, message: &str) -> Step<()> {
        if phase != "rolling_back" {
            check_interrupted()?;
        }
        self.record.phase = phase.into();
        self.record.message = message.into();
        self.record.updated_at = epoch();
        self.record
            .write(&self.host.dir.join("state.json"))
            .message("Operation state could not be recorded")
    }

    pub(crate) fn terminal(&mut self, phase: &str, result: ResultState, message: &str) {
        self.record.phase = phase.into();
        self.record.result = result;
        self.record.message = message.into();
        self.record.updated_at = epoch();
    }

    pub(crate) fn write_terminal(&self) -> io::Result<()> {
        self.record.write(&self.host.dir.join("state.json"))
    }

    pub(crate) fn capture_recover(&mut self) -> Step<()> {
        if !self
            .host
            .pids()
            .message("Reading Spike process state failed")?
            .is_empty()
        {
            return Err("Spike must be stopped before capture recovery".into());
        }
        // Capture journals use the canonical file path. Both owners can
        // exist if a machine lost power while switching layouts.
        let mut owners = Vec::new();
        for name in ["effective.conf", crate::snapshot::CURRENT_EFFECTIVE] {
            let path = self.host.paths.etc.join(name);
            match read_regular(&path) {
                Ok(_) => owners.push(path),
                Err(err) if err.kind() == io::ErrorKind::NotFound => (),
                Err(_) => return Err("Invalid effective Profile for capture recovery".into()),
            }
        }
        if owners.is_empty() {
            return Err("No effective Profile is available for capture recovery".into());
        }
        self.record.action_taken = "recover".into();
        self.progress(
            "recovering_capture",
            "Recovering owner-scoped capture resources",
        )?;
        let mut failed = false;
        for profile in owners {
            failed |= self.host.capture_recover(&profile).is_err();
        }
        if failed {
            return Err("Capture recovery failed".into());
        }
        self.terminal(
            "committed",
            ResultState::Succeeded,
            "Capture recovery completed",
        );
        Ok(())
    }

    pub(crate) fn freeze(&mut self, journals: &[&Path]) -> Step<PathBuf> {
        let input = match &self.frozen {
            Some(input) => input.clone(),
            None => {
                let dir = self.host.dir.join("candidate-config");
                for dir in [dir.clone(), dir.join("override"), dir.join("delta")] {
                    directory(&dir).message("Freezing the candidate configuration failed")?;
                }
                let input = dir.join("spike");
                journal::copy(&self.host.paths.config, &input, 0o600)
                    .message("Freezing the candidate configuration failed")?;
                self.frozen = Some(input.clone());
                input
            }
        };
        for path in journals {
            let owner = read_line(&path.join("operation-id"))
                .message("Reading candidate journal ownership failed")?;
            if owner != self.record.operation_id {
                return Err("Candidate journal ownership changed".into());
            }
            let target = path.join("candidate.uci");
            if journal::exists(&target).message("Reading candidate journal failed")?
                && !target.symlink_metadata().is_ok_and(|m| m.is_file())
            {
                return Err("Recording the candidate configuration failed".into());
            }
            journal::copy(&input, &target, 0o600)
                .message("Recording the candidate configuration failed")?;
        }
        Ok(input)
    }

    pub(crate) fn uci_apply(&mut self) -> Step<()> {
        self.progress(
            "awaiting_uci",
            "Waiting for LuCI to commit the staged UCI configuration",
        )?;
        let baseline = read_line(&self.host.dir.join("uci.baseline"))
            .message("Reading the UCI baseline failed")?;
        let mut changed = false;
        for _ in 0..system::confirmation_timeout() {
            let current = self.uci_fingerprint()?;
            changed |= current != baseline;
            if self.host.dir.join("uci.confirmed").is_file() {
                if current == baseline {
                    self.terminal(
                        "committed",
                        ResultState::Succeeded,
                        "The UCI configuration is already active",
                    );
                    return Ok(());
                }
                return self.apply("apply", None);
            }
            system::wait_tick().message("The apply worker exited unexpectedly")?;
        }
        if self.uci_fingerprint()? != baseline {
            return self.apply("apply", None);
        }
        if changed {
            self.terminal(
                "rolled_back",
                ResultState::Failed,
                "LuCI restored the previous UCI configuration; the runtime was not changed",
            );
        } else {
            self.terminal(
                "failed",
                ResultState::Failed,
                "The LuCI UCI apply was not completed; the runtime was not changed",
            );
        }
        Ok(())
    }

    fn uci_fingerprint(&self) -> Step<String> {
        match read_regular(&self.host.paths.config) {
            Ok(file) => {
                crate::digest::sha256(file).message("Reading the saved configuration failed")
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(_) => Err("Reading the saved configuration failed".into()),
        }
    }

    pub(crate) fn apply(
        &mut self,
        requested: &str,
        profile: Option<&journal::Profile>,
    ) -> Step<()> {
        let pids = self
            .host
            .pids()
            .message("Reading the running state failed")?;
        let running = !pids.is_empty();
        let mut journal = if profile.is_none() {
            Some(
                Config::prepare(self.host.paths, &self.baseline, self.record, running).message(
                    "Preparing configuration recovery failed; the runtime was not changed",
                )?,
            )
        } else {
            None
        };
        if requested == "restart" {
            let result = self.restart(
                journal
                    .as_mut()
                    .expect("restart uses a configuration journal"),
                pids.len() == 1,
            );
            if result.is_err()
                && let Some(journal) = journal.as_ref()
                && !journal.mutation
            {
                let _ = journal::clear(&journal.dir);
            }
            return result;
        }
        let result = self.transition(requested, running, journal.as_mut(), profile);
        if result.is_err()
            && let Some(commit) =
                proof::committed_snapshot(self.host.paths, &self.record.operation_id)
            && commit.action == self.record.action
        {
            self.terminal("finalize_failed", ResultState::Failed,
                "The configuration was committed but could not be confirmed durable; recovery data was retained");
            return Ok(());
        }
        if let Err(error) = result {
            self.transition_failed(&error, running, journal.as_ref(), profile)?;
        }
        if self.record.result == ResultState::Running {
            self.terminal(
                "committed",
                ResultState::Succeeded,
                "The candidate configuration is active",
            );
        }
        if let Some(journal) = journal.as_ref()
            && (self.record.result == ResultState::Succeeded
                || self.record.phase == "rolled_back"
                || !journal.mutation)
        {
            self.write_terminal()
                .message("Recording the configuration outcome failed")?;
            journal::clear(&journal.dir).message("Cleaning up configuration recovery failed")?;
        }
        Ok(())
    }

    fn transition(
        &mut self,
        requested: &str,
        running: bool,
        mut journal: Option<&mut Config>,
        profile: Option<&journal::Profile>,
    ) -> Step<()> {
        if let Some(journal) = journal.as_deref_mut() {
            journal.mark_mutation().message(
                "Recording configuration mutation intent failed; the runtime was not changed",
            )?;
        }
        if matches!(requested, "start" | "stop") {
            self.enabled_pending = true;
            let enabled = if requested == "start" {
                "spike.main.enabled=1"
            } else {
                "spike.main.enabled=0"
            };
            self.host
                .submit_uci(&["set", enabled])
                .message("Saving the enabled state failed")?;
            check_interrupted()?;
            self.host
                .submit_uci(&["commit", "spike"])
                .message("Saving the enabled state failed")?;
            self.enabled_pending = false;
        }
        let journals: Vec<&Path> = journal
            .iter()
            .map(|entry| entry.dir.as_path())
            .chain(profile.iter().map(|entry| entry.dir.as_path()))
            .collect();
        let input = self.freeze(&journals)?;
        let sources = source::fingerprint(self.host.paths, Some(&input))
            .message("Reading candidate source identity failed")?;
        let enabled = flag(&value("enabled", Some(&input), "0"));
        let candidate = self.host.dir.join("candidate.conf");
        if requested != "stop" && enabled {
            self.progress("validating", "Validating the candidate configuration")?;
            system::validate_control_api(Some(&input)).message(
                "TCP control requires a loopback address, a valid port and a bearer token",
            )?;
            self.host
                .render(Some(&input))
                .and_then(|()| {
                    self.host
                        .check(&candidate, flag(&value("compat_strict", Some(&input), "0")))
                })
                .message("Candidate validation failed")?;
        }
        if source::fingerprint(self.host.paths, Some(&input))
            .message("Profile sources changed during candidate preparation")?
            != sources
        {
            return Err("Profile sources changed during candidate preparation".into());
        }
        let saved_differs = !same_file(&input, &self.baseline.join("active.uci"))?;
        if saved_differs {
            self.progress(
                "syncing_subscriptions",
                "Synchronizing subscription schedules",
            )?;
            self.host
                .sync_subscriptions(&input)
                .message("Subscription schedule validation failed")?;
        }
        let startup = startup_fingerprint(&input)?;
        let active = read_line(&self.baseline.join("active.fingerprint")).unwrap_or_default();
        let active_sources =
            read_line(&self.baseline.join("active.source.fingerprint")).unwrap_or_default();
        let effective = self.host.paths.etc.join(crate::snapshot::CURRENT_EFFECTIVE);
        let action = if requested == "stop" || !enabled {
            if running { "stop" } else { "none" }
        } else if !running {
            "start"
        } else if active != startup || !effective.is_file() {
            "restart"
        } else if sources.has_external_sources
            || sources.digest != active_sources
            || !same_file(&candidate, &effective)?
            || requested == "reload"
        {
            "reload"
        } else {
            "none"
        };

        self.runtime_transition(action, &input, &candidate, journal)?;
        if crate::signal::interrupted() {
            return Err("The apply worker exited before configuration commit".into());
        }
        let mut commit = self.record.clone();
        commit.phase = "committed".into();
        commit.result = ResultState::Succeeded;
        commit.message = "The active configuration was committed".into();
        commit.updated_at = epoch();
        snapshot::publish(
            self.host.paths,
            &input,
            &startup,
            &sources.digest,
            &commit,
            self.subscription_commit.as_deref(),
        )
        .message("Recording the active configuration failed")?;
        let text = match action {
            "none" => "Configuration is already active",
            "stop" => "Spike is stopped",
            _ => "The candidate configuration is active",
        };
        self.terminal("committed", ResultState::Succeeded, text);
        Ok(())
    }

    fn runtime_transition(
        &mut self,
        action: &str,
        input: &Path,
        candidate: &Path,
        journal: Option<&mut Config>,
    ) -> Step<()> {
        if action == "none" {
            return self.progress("committing", "Recording the active configuration");
        }
        if matches!(action, "start" | "restart") {
            self.capture(input)?;
        }
        if action == "start" {
            self.doctor(input)?;
        }
        if action == "reload" {
            self.bound = Some(
                self.host
                    .identity()
                    .message("The runtime connection could not be bound before reload")?,
            );
        }
        if let Some(journal) = journal {
            journal
                .mark_runtime()
                .message("Recording runtime mutation intent failed")?;
        }
        if action == "stop" {
            self.record.action_taken = "stop".into();
            self.progress("stopping", "Stopping Spike")?;
            self.host.stop().message("Spike could not be stopped")?;
            return self
                .host
                .wait_stopped()
                .message("Spike did not stop before the deadline");
        }
        if action != "reload" {
            self.record.action_taken = action.into();
        }
        check_interrupted()?;
        publication::activate(
            self.host.paths,
            Some(candidate),
            &self.host.dir.join(snapshot::CURRENT_MODULE),
        )
        .message("The candidate configuration could not be activated")?;
        if action == "reload" {
            self.record.action_taken = "reload".into();
            self.progress("previewing_reload", "Classifying runtime changes")?;
            let identity = self.bound.as_ref().expect("reload bound the runtime");
            match self.host.preview(identity) {
                Ok(false) => {
                    self.progress("reloading", "Applying a new runtime snapshot")?;
                    return self
                        .host
                        .reload(self.bound.as_ref().expect("reload bound the runtime"))
                        .message("Spike rejected the runtime reload");
                }
                Ok(true) => {
                    self.record.action_taken = "none".into();
                    self.capture(input)?;
                    self.record.action_taken = "restart".into();
                }
                Err(_) => {
                    if self
                        .host
                        .identity()
                        .is_ok_and(|current| current == *identity)
                    {
                        self.record.action_taken = "none".into();
                    }
                    return Err("Reload preview rejected the candidate".into());
                }
            }
        }
        if self.record.action_taken == "restart" {
            self.progress(
                "stopping_for_preflight",
                "Stopping Spike before host preflight",
            )?;
            self.host
                .stop()
                .message("Spike could not be stopped for host preflight")?;
            self.host
                .wait_stopped()
                .message("Spike did not stop before the preflight deadline")?;
            self.doctor(input)?;
        }
        self.progress(
            "restarting",
            if action == "reload" {
                "Runtime changes require a restart"
            } else {
                "Starting Spike with the candidate configuration"
            },
        )?;
        self.host
            .start_candidate(input)
            .message(if action == "reload" {
                "Spike could not restart"
            } else {
                "Spike could not be started"
            })?;
        self.progress("waiting_ready", "Waiting for Spike readiness")?;
        self.host.wait_ready(Some(input))
    }

    fn capture(&mut self, input: &Path) -> Step<()> {
        self.progress("checking_capture", "Checking the capture plan")?;
        self.host
            .plan(Some(input))
            .message("Capture preflight failed")
    }

    fn doctor(&mut self, input: &Path) -> Step<()> {
        self.progress("checking_host", "Checking host prerequisites")?;
        self.host
            .doctor(Some(input))
            .message("Host preflight failed")
    }

    fn restart(&mut self, journal: &mut Config, running: bool) -> Step<()> {
        if !running || !self.baseline.join(snapshot::EFFECTIVE).is_file() {
            self.terminal(
                "failed",
                ResultState::Failed,
                if running {
                    "No applied runtime snapshot is available"
                } else {
                    "Spike is not running"
                },
            );
            self.write_terminal()
                .message("Recording the restart outcome failed")?;
            return journal::clear(&journal.dir)
                .message("Cleaning up configuration recovery failed");
        }
        check_interrupted()?;
        journal
            .mark_mutation()
            .and_then(|()| journal.mark_runtime())
            .message("Recording runtime mutation intent failed")?;
        self.record.action_taken = "restart".into();
        self.progress("restarting", "Restarting the last applied runtime snapshot")?;
        self.host
            .restart_applied()
            .message("Spike could not restart the applied configuration")?;
        self.progress("waiting_ready", "Waiting for Spike readiness")?;
        self.host.wait_ready(None)?;
        self.terminal(
            "committed",
            ResultState::Succeeded,
            "Spike restarted with the last applied configuration",
        );
        journal
            .settle(self.record)
            .message("Recording the restart outcome failed")?;
        self.write_terminal()
            .message("Recording the restart outcome failed")?;
        journal::clear(&journal.dir).message("Cleaning up configuration recovery failed")
    }

    fn transition_failed(
        &mut self,
        error: &str,
        running: bool,
        journal: Option<&Config>,
        profile: Option<&journal::Profile>,
    ) -> Step<()> {
        if profile.is_none() && !journal.is_some_and(|journal| journal.mutation) {
            self.terminal("failed", ResultState::Failed, error);
            return Ok(());
        }
        let taken = self.record.action_taken.clone();
        let reverted = self.rollback(running, journal, profile).is_ok();
        if reverted {
            self.terminal(
                "rolled_back",
                ResultState::Failed,
                &format!("{error}; the previous runtime configuration was restored"),
            );
            if let Some(journal) = journal {
                journal
                    .settle(self.record)
                    .message("Recording the rollback outcome failed")?;
            }
        } else {
            self.terminal(
                "rollback_failed",
                ResultState::Failed,
                &format!("{error}; automatic rollback failed"),
            );
        }
        self.record.action_taken = taken;
        Ok(())
    }

    fn rollback(
        &mut self,
        running: bool,
        journal: Option<&Config>,
        profile: Option<&journal::Profile>,
    ) -> Step<()> {
        self.progress(
            "rolling_back",
            "Restoring the last known good configuration",
        )?;
        let baseline = journal.map_or_else(|| self.baseline.clone(), Config::baseline_dir);
        if let Some(journal) = journal {
            journal
                .verify_identity(self.host.paths)
                .message("The active configuration changed during recovery")?;
        }
        let uci = baseline.join("active.uci");
        self.restore_files(&baseline, false)?;
        if self.enabled_pending {
            self.host
                .revert_enabled()
                .message("Restoring the enabled state failed")?;
        }
        if let Some(profile) = profile {
            profile
                .restore()
                .message("Restoring the previous Profile failed")?;
        }
        if uci.is_file() {
            self.host
                .sync_subscriptions(&uci)
                .message("Restoring subscription schedules failed")?;
        } else if profile.is_some() && self.host.paths.config.is_file() {
            self.host
                .sync_subscriptions(&self.host.paths.config)
                .message("Restoring subscription schedules failed")?;
        }
        match self.record.action_taken.as_str() {
            "reload" if running => self
                .host
                .reload(self.bound.as_ref().ok_or("Runtime identity was lost")?)
                .message("Restoring the runtime configuration failed")?,
            "restart" | "start" | "stop" => self.restore_running(running, false)?,
            _ => {}
        }
        if let Some(profile) = profile {
            profile
                .mark("restored", &self.record.operation_id)
                .message("Recording Profile restoration failed")?;
        }
        Ok(())
    }

    pub(crate) fn prepare_profile(
        &self,
        name: &str,
        runtime: bool,
    ) -> io::Result<journal::Profile> {
        let running = !self.host.pids()?.is_empty();
        journal::Profile::prepare(
            self.host.paths,
            &self.record.operation_id,
            self.frozen.as_deref(),
            running,
            name,
            runtime,
        )
    }

    pub(crate) fn undo_profile(&mut self, journal: &journal::Profile, message: &str) -> Step<()> {
        if journal
            .restore()
            .and_then(|()| journal.mark("restored", &journal.owner))
            .is_ok()
        {
            self.terminal(
                "rolled_back",
                ResultState::Failed,
                &format!("{message}; the previous Profile was restored"),
            );
            self.write_terminal()
                .message("Recording the Profile outcome failed")?;
            journal::clear(&journal.dir).message("Cleaning up Profile recovery failed")
        } else {
            self.terminal(
                "rollback_failed",
                ResultState::Failed,
                &format!("{message}; Profile rollback failed"),
            );
            Ok(())
        }
    }

    pub(crate) fn restore_files(&self, baseline: &Path, legacy: bool) -> Step<()> {
        let effective = baseline.join(snapshot::EFFECTIVE);
        publication::activate(
            self.host.paths,
            effective.is_file().then_some(effective.as_path()),
            &baseline.join(snapshot::MODULE),
        )
        .message("Restoring the last known good configuration failed")?;
        if legacy {
            journal::copy(&baseline.join("active.uci"), &self.host.paths.config, 0o600)
                .message("Restoring the saved configuration failed")?;
        }
        Ok(())
    }

    pub(crate) fn restore_running(&self, running: bool, interruptible: bool) -> Step<()> {
        if running {
            self.host
                .restart_applied()
                .message("Spike could not restart the applied configuration")?;
            self.host.wait_ready_mode(
                if interruptible {
                    self.frozen.as_deref()
                } else {
                    None
                },
                interruptible,
            )
        } else {
            self.host.stop().message("Spike could not be stopped")?;
            self.host
                .wait_stopped_mode(interruptible)
                .message("Spike did not stop before the deadline")
        }
    }

    pub(crate) fn recover(&mut self) -> Step<()> {
        if self
            .host
            .paths
            .journal_present("core/recovery")
            .unwrap_or(true)
            || self
                .host
                .paths
                .journal_present("profile-recovery")
                .unwrap_or(true)
        {
            return Err("Another recovery is pending".into());
        }
        let journal = Config::read(self.host.paths)
            .message("Configuration recovery data could not be validated")?;
        let committed = proof::committed_snapshot(self.host.paths, &journal.owner);
        if committed.is_some() {
            snapshot::ensure_durable(self.host.paths)
                .message("Confirming the active snapshot failed; recovery data was retained")?;
        }
        let mut proof = committed.or(journal
            .receipt()
            .message("Reading the recovery receipt failed")?);
        let mut recovered = false;
        if proof.is_none() && journal.mutation {
            journal
                .verify_identity(self.host.paths)
                .message("The active configuration changed during recovery")?;
            self.record.action_taken = "recover".into();
            self.progress(
                "recovering",
                "Restoring the retained configuration and running state",
            )?;
            let baseline = journal.baseline_dir();
            self.restore_files(&baseline, journal.version == 1)?;
            if matches!(journal.action.as_str(), "start" | "stop") {
                self.host
                    .revert_enabled()
                    .message("Restoring the enabled state failed")?;
            }
            self.host
                .sync_subscriptions(&baseline.join("active.uci"))
                .message("Restoring subscription schedules failed")?;
            if journal.runtime {
                self.restore_running(journal.running, true)?;
                recovered = true;
            }
            self.terminal(
                "committed",
                ResultState::Succeeded,
                "The previous runtime configuration was restored",
            );
            journal
                .settle(self.record)
                .message("Recording the configuration recovery outcome failed")?;
            proof = Some(self.record.clone());
        }
        if let Some(proof) = proof {
            let proof_id = proof.operation_id.clone();
            self.publish_old(proof, "The configuration transition was settled")?;
            if proof_id != journal.owner {
                let previous = Record {
                    operation_id: journal.owner.clone(),
                    action: journal.action.clone(),
                    phase: "rolled_back".into(),
                    result: ResultState::Failed,
                    message: String::new(),
                    action_taken: "recover".into(),
                    subscription_result: None,
                    started_at: journal.started,
                    updated_at: epoch(),
                };
                self.publish_old(previous, "The configuration transition was settled")?;
            }
        }
        self.record.action_taken = if recovered { "recover" } else { "none" }.into();
        self.terminal(
            "committed",
            ResultState::Succeeded,
            "Configuration recovery completed",
        );
        self.write_terminal()
            .message("Recording the configuration recovery outcome failed")?;
        journal::clear(&journal.dir).message("Cleaning up configuration recovery failed")
    }

    fn publish_old(&self, mut record: Record, message: &str) -> Step<()> {
        if !crate::operation::valid_id(&record.operation_id) {
            return Err("The recovery receipt was invalid".into());
        }
        let dir = self.host.paths.operations().join(&record.operation_id);
        directory(&dir).message("Recording the previous configuration outcome failed")?;
        record.message = message.into();
        record.updated_at = epoch();
        record
            .write(&dir.join("state.json"))
            .message("Recording the previous configuration outcome failed")
    }
}

pub(crate) trait IoMessage<T> {
    fn message(self, message: &str) -> Step<T>;
}

impl<T> IoMessage<T> for io::Result<T> {
    fn message(self, message: &str) -> Step<T> {
        self.map_err(|error| {
            eprintln!("{message}: {error}");
            message.into()
        })
    }
}

pub(crate) fn check_interrupted() -> Step<()> {
    if crate::signal::interrupted() {
        return Err("The apply worker exited unexpectedly".into());
    }
    Ok(())
}

fn same_file(left: &Path, right: &Path) -> Step<bool> {
    let open = |path: &Path| match read_regular(path) {
        Ok(file) => crate::digest::sha256(file).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    };
    let left = open(left).message("Reading the candidate configuration failed")?;
    let right = open(right).message("Reading the active configuration failed")?;
    Ok(left.is_some() && left == right)
}

fn startup_fingerprint(input: &Path) -> Step<String> {
    use std::fmt::Write;
    let mut values = format!("profile={}\n", crate::snapshot::CURRENT_EFFECTIVE);
    for key in [
        "listen",
        "mixed_port",
        "http_port",
        "socks_port",
        "wifi_access",
        "wifi_http_port",
        "proxy_auth",
        "log_format",
        "log_level",
        "capture",
        "tun_name",
        "tun_mtu",
        "tun_auto_route",
        "tproxy_port",
        "tproxy_mode",
        "gateway_enabled",
        "gateway_interface",
        "gateway_client_cidr",
        "ensure_forwarding",
        "disable_skip_proxy",
    ] {
        let _ = writeln!(values, "{key}={}", value(key, Some(input), ""));
    }
    if flag(&value("api_tcp", Some(input), "0")) {
        for (key, default) in [
            ("api_listen", "127.0.0.1"),
            ("api_port", "6153"),
            ("api_token", ""),
        ] {
            let _ = writeln!(values, "{key}={}", value(key, Some(input), default));
        }
    }
    crate::digest::sha256(values.as_bytes()).message("Reading the startup identity failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn invalid_preparation_or_intent_prevents_configuration_changes() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let paths = crate::operation::Paths {
            run: root.join("run"),
            state: root.join("state"),
            config: root.join("saved.uci"),
            etc: root.join("etc"),
            state_root: root.join("state-root"),
            binary: root.join("mock-engine"),
            proc: root.join("proc"),
        };
        let baseline = root.join("baseline");
        let operation = root.join("operation");
        fs::create_dir(&paths.state).unwrap();
        fs::create_dir_all(paths.etc.join("profiles")).unwrap();
        fs::create_dir(&baseline).unwrap();
        let applied_uci = baseline.join("active.uci");
        fs::create_dir(&applied_uci).unwrap();
        fs::write(&paths.config, "mock-saved").unwrap();
        let effective = paths.etc.join(crate::snapshot::CURRENT_EFFECTIVE);
        fs::write(&effective, "mock-effective").unwrap();
        let mut record = Record {
            operation_id: "100-1".into(),
            action: "start".into(),
            phase: "queued".into(),
            result: ResultState::Running,
            message: "mock-queued".into(),
            action_taken: "none".into(),
            subscription_result: None,
            started_at: 1,
            updated_at: 1,
        };
        assert!(Config::prepare(&paths, &baseline, &record, false).is_err());
        assert_eq!(fs::read_dir(&paths.state).unwrap().count(), 0);
        fs::remove_dir(&applied_uci).unwrap();
        fs::write(applied_uci, "mock-baseline").unwrap();
        let mut journal = Config::prepare(&paths, &baseline, &record, false).unwrap();
        let intent = journal.dir.join("mutation-intent");
        fs::create_dir(&intent).unwrap();
        let mut session = Session::new(
            Host {
                paths: &paths,
                dir: &operation,
                lease: None,
            },
            &mut record,
        );
        assert_eq!(
            session
                .transition("start", false, Some(&mut journal), None)
                .unwrap_err(),
            "Recording configuration mutation intent failed; the runtime was not changed"
        );
        assert!(!journal.mutation);
        assert!(intent.is_dir());
        assert!(!operation.exists());
        assert_eq!(fs::read_to_string(&paths.config).unwrap(), "mock-saved");
        assert_eq!(fs::read_to_string(effective).unwrap(), "mock-effective");
    }

    #[test]
    fn freeze_retries_blocked_writes_and_keeps_the_journal_copy_after_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let paths = crate::operation::Paths {
            run: root.join("run"),
            state: root.join("state"),
            config: root.join("saved.uci"),
            etc: root.join("etc"),
            state_root: root.join("state-root"),
            binary: root.join("mock-engine"),
            proc: root.join("proc"),
        };
        let dir = root.join("operation");
        let journal = paths.state.join("configuration-recovery");
        fs::create_dir_all(&journal).unwrap();
        fs::write(journal.join("operation-id"), "100-1\n").unwrap();
        let original = b"config spike 'mock-main'\n";
        let updated = b"config spike 'mock-new'\n";
        fs::write(&paths.config, original).unwrap();
        let mut record = Record {
            operation_id: "100-1".into(),
            action: "apply".into(),
            phase: "queued".into(),
            result: ResultState::Running,
            message: "mock-queued".into(),
            action_taken: "none".into(),
            subscription_result: None,
            started_at: 1,
            updated_at: 1,
        };
        let mut session = Session::new(
            Host {
                paths: &paths,
                dir: &dir,
                lease: None,
            },
            &mut record,
        );
        let candidate = dir.join("candidate-config/spike");
        fs::create_dir_all(&candidate).unwrap();
        assert!(session.freeze(&[&journal]).is_err());
        assert!(session.frozen.is_none());
        let retained = journal.join("candidate.uci");
        assert!(!retained.exists());
        fs::remove_dir(&candidate).unwrap();

        symlink(&paths.config, &retained).unwrap();
        assert!(session.freeze(&[&journal]).is_err());
        assert!(retained.symlink_metadata().unwrap().is_symlink());
        fs::remove_file(&retained).unwrap();
        let raw = std::ffi::CString::new(retained.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: raw is a terminated path in this test's private directory.
        assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
        assert!(session.freeze(&[&journal]).is_err());
        fs::remove_file(&retained).unwrap();
        assert_eq!(fs::read(&paths.config).unwrap(), original);

        fs::write(&paths.config, updated).unwrap();
        assert_eq!(session.freeze(&[&journal]).unwrap(), candidate);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(fs::read(retained).unwrap(), original);
        assert_eq!(fs::read(&paths.config).unwrap(), updated);
        assert!(crate::source::uci("spike.main.capture", Some(&candidate)).is_err());
    }
}
