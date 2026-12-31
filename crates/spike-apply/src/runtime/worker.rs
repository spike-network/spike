use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::lease::{self, Lease};
use crate::operation::{Paths, Record, Reply, ResultState, epoch, valid_id};
use crate::private_file::{remove, sibling_write};
use crate::signal;

const CORE_PENDING: &str = "Core recovery is pending; run spike-apply submit core-rollback";
const CONFIG_PENDING: &str =
    "configuration recovery is pending; run spike-apply submit config-recover";
const PROFILE_PENDING: &str =
    "Profile recovery is pending; run spike-apply submit profile-recover before another transition";

pub(crate) fn submit(paths: &Paths, action: &str, argument: &str) -> Reply {
    if let Err(message) = validate_action(action, argument) {
        return Reply::error(2, message);
    }
    let failed = || Reply::error(2, "lifecycle admission could not be prepared");
    if paths.prepare().is_err() {
        return failed();
    }
    let started_at = epoch();
    let id = format!("{started_at}-{}", std::process::id());
    let lease = match Lease::acquire(&paths.run, &id) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            let owner = lease::read_line(&paths.run.join("lock/operation_id"))
                .or_else(|_| lease::read_line(&paths.run.join("current")))
                .unwrap_or_default();
            return Reply::new(
                3,
                json!({"ok":false,"busy":true,"operation_id":owner,
                "error":"another Spike transition is active"}),
            );
        }
        Err(_) => return failed(),
    };
    match pending_recovery(paths, action) {
        Ok(Some(error)) => {
            return Reply::new(
                4,
                json!({"ok":false,"recovery_required":true,"error":error}),
            );
        }
        Ok(None) => {}
        Err(_) => return failed(),
    }

    let mut record = Record {
        operation_id: id.clone(),
        action: action.into(),
        phase: "queued".into(),
        result: ResultState::Running,
        message: "Operation queued".into(),
        action_taken: "none".into(),
        subscription_result: None,
        started_at,
        updated_at: started_at,
    };
    let dir = paths.operations().join(&id);
    use std::os::unix::fs::DirBuilderExt;
    if fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
        return failed();
    }
    if prepare_record(paths, &dir, &record).is_err() {
        let _ = remove(&dir);
        return failed();
    }
    prune(paths, &id);
    if spawn(&dir, &id, action, argument, &lease).is_err() {
        record.fail("The apply worker could not be started");
        let _ = record.write(&dir.join("state.json"));
        scrub(&dir);
        return failed();
    }
    lease.handoff();
    Reply::new(0, json!({"ok":true,"operation_id":id,"phase":"queued"}))
}

fn pending_recovery(paths: &Paths, action: &str) -> io::Result<Option<&'static str>> {
    if matches!(
        action,
        "luci-install" | "luci-prepare" | "apply-prepare" | "apply-install" | "apply-rollback"
    ) && paths.journal_present("luci/recovery")?
    {
        return Ok(Some(
            "LuCI recovery is pending; run spike-apply submit luci-rollback",
        ));
    }
    if paths.journal_present("core/recovery")? {
        return Ok((action != "core-rollback").then_some(CORE_PENDING));
    }
    Ok(
        (action != "config-recover" && paths.journal_present("configuration-recovery")?)
            .then_some(CONFIG_PENDING),
    )
}

fn prepare_record(paths: &Paths, dir: &Path, record: &Record) -> io::Result<()> {
    sibling_write(
        &dir.join("started_at"),
        format!("{}\n", record.started_at).as_bytes(),
    )?;
    if record.action == "uci-apply" {
        let fingerprint = match lease::read_regular(&paths.config) {
            Ok(config) => format!("{}\n", crate::digest::sha256(config)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        sibling_write(&dir.join("uci.baseline"), fingerprint.as_bytes())?;
    }
    record.write(&dir.join("state.json"))?;
    sibling_write(
        &paths.run.join("current"),
        format!("{}\n", record.operation_id).as_bytes(),
    )
}

fn spawn(dir: &Path, id: &str, action: &str, argument: &str, lease: &Lease<'_>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let exe = Path::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe()?;
    let log = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("detail.log"))?;
    let mut command = Command::new(exe);
    command
        .args(["_run", id, action, argument])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    lease.pass_to(&mut command);
    command.spawn()?;
    Ok(())
}

pub(crate) fn confirm(paths: &Paths, id: &str) -> Reply {
    if !valid_id(id) {
        return Reply::error(2, "invalid operation id");
    }
    let dir = paths.operations().join(id);
    if !lease::owns_live_lease(&paths.run, id)
        || !real_directory(&dir)
        || !dir.join("state.json").is_file()
    {
        return Reply::error(4, "operation is not active");
    }
    let Ok(record) = Record::read(&dir.join("state.json"), id) else {
        return Reply::error(4, "operation is not active");
    };
    if record.result != ResultState::Running {
        return Reply::error(4, "operation is not active");
    }
    if record.action != "uci-apply" {
        return Reply::error(4, "operation does not accept UCI confirmation");
    }
    if sibling_write(&dir.join("uci.confirmed"), b"").is_err() {
        return Reply::error(1, "UCI confirmation could not be recorded");
    }
    Reply::new(0, json!({"ok":true,"operation_id":id}))
}

pub(crate) fn run(paths: &Paths, id: &str, action: &str, argument: &str) -> u8 {
    if !valid_id(id) || signal::watch().is_err() {
        return 1;
    }
    let Ok(worker_lease) = Lease::claim(&paths.run, id) else {
        return 1;
    };
    let dir = paths.operations().join(id);
    if !real_directory(&dir) {
        return 1;
    }
    let state = dir.join("state.json");
    let Ok(mut record) = Record::read(&state, id) else {
        return 1;
    };
    if record.action != action || record.phase != "queued" || record.result != ResultState::Running
    {
        return 1;
    }

    let host = crate::system::Host {
        paths,
        dir: &dir,
        lease: Some(&worker_lease),
    };
    let mut session = crate::configuration::Session::new(host, &mut record);
    let result = match pending_recovery(paths, action) {
        Ok(Some(CORE_PENDING)) => {
            Err("Core recovery is pending; no new transition was started".into())
        }
        Ok(Some(_)) => {
            Err("Configuration recovery is pending; no new transition was started".into())
        }
        Err(_) => Err("Reading recovery state failed; no new transition was started".into()),
        Ok(None)
            if !matches!(action, "config-recover" | "profile-recover")
                && paths.journal_present("profile-recovery").unwrap_or(true) =>
        {
            Err(PROFILE_PENDING.into())
        }
        Ok(None) => run_action(&mut session, action, argument),
    };
    let signal = signal::received();
    if let Err(error) = result {
        if session.is_running() {
            let phase = if matches!(action, "config-recover" | "profile-recover") {
                "recovery_failed"
            } else {
                "failed"
            };
            session.terminal(phase, ResultState::Failed, &error);
        } else {
            eprintln!("{error}");
        }
    }
    let success = record.result == ResultState::Succeeded;
    let published = record.write(&state).is_ok();
    let _ = remove(&dir.join("core"));
    scrub(&dir);
    if signal == 0 {
        u8::from(!success || !published)
    } else {
        128 + signal as u8
    }
}

fn run_action(
    session: &mut crate::configuration::Session<'_>,
    action: &str,
    argument: &str,
) -> Result<(), String> {
    use crate::configuration::IoMessage;

    crate::journal::discard_staging(&session.paths().state)
        .message("Cleaning up abandoned apply staging failed")?;
    if action == "check-updates" {
        return crate::updates::check(session);
    }
    if matches!(action, "apply-prepare" | "apply-install" | "apply-rollback") {
        return crate::coordinator::run(session, action, argument);
    }
    if matches!(action, "luci-prepare" | "luci-install" | "luci-rollback") {
        return crate::luci::run(session, action, argument);
    }
    if matches!(action, "core-prepare" | "core-install" | "core-rollback") {
        return crate::core_transition::run(session, action, argument);
    }
    if action == "capture-recover" {
        // Resource cleanup has no candidate, configuration rollback or cache replay.
        return session.capture_recover();
    }
    if action == "config-recover" {
        return session.recover();
    }
    if action == "profile-recover" {
        return crate::profile::recover(session);
    }
    session
        .load()
        .message("Reading the applied configuration failed")?;
    if crate::subscription::replay(session, argument)? {
        return Ok(());
    }
    match action {
        "subscription" | "subscription-rollback" => crate::subscription::run(session, argument),
        "uci-apply" => session.uci_apply(),
        "profile-write" | "profile-create" | "profile-delete" => {
            crate::profile::mutate(session, argument, action == "profile-delete")
        }
        _ if crate::journal::is_configuration(action) => session.apply(action, None),
        _ => Err("This action is not implemented by the Rust coordinator yet".into()),
    }
}

fn real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

fn prune(paths: &Paths, current: &str) {
    let mut protected = std::collections::BTreeSet::new();
    protected.insert(current.to_owned());
    let journal = paths.state.join("configuration-recovery");
    if let Ok(source) = lease::read_line(&journal.join("operation-id")) {
        protected.insert(source);
    }
    if let Some(settled) = lease::read_regular(&journal.join("settled.json"))
        .ok()
        .and_then(|file| serde_json::from_reader::<_, Value>(file).ok())
        .and_then(|value| value["operation_id"].as_str().map(str::to_owned))
    {
        protected.insert(settled);
    }
    for dir in ["profile-recovery", "core/recovery", "luci/recovery"] {
        let recovery = paths.state.join(dir);
        for marker in ["operation-id", "restored"] {
            if let Ok(id) = lease::read_line(&recovery.join(marker)) {
                protected.insert(id);
            }
        }
    }
    let mut retained = 0;
    for id in paths.operation_ids().unwrap_or_default() {
        if protected.contains(&id) {
            continue;
        }
        let dir = paths.operations().join(id);
        scrub(&dir);
        if dir.join("core-previous").is_file() {
            continue;
        }
        retained += 1;
        if retained > 19 {
            let _ = remove(&dir);
        }
    }
}

fn scrub(dir: &Path) {
    for name in [
        "active-baseline",
        "candidate-config",
        ".spike-client-policies",
        ".spike-client-policies-v1",
        ".client-policy.current.sgmodule",
        "subscription-finalize",
        "subscription-stage",
        "candidate.conf",
        "core-candidate.conf",
        "core",
        "input.conf",
        "input.ready",
        "input.error",
        "luci.spike",
        "profile.backup",
        "profile-checked.conf",
        "ready.json.tmp",
        "procd.json.tmp",
    ] {
        let _ = remove(&dir.join(name));
    }
    let _ = trim_log(&dir.join("detail.log"));
}

fn trim_log(path: &Path) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};
    const MAX_BYTES: u64 = 131_072;
    let mut file: File = lease::read_regular(path)?;
    if file.metadata()?.len() > MAX_BYTES {
        file.seek(SeekFrom::End(-(MAX_BYTES as i64)))?;
        let mut tail = Vec::new();
        file.take(MAX_BYTES).read_to_end(&mut tail)?;
        sibling_write(path, &tail)?;
    }
    Ok(())
}

fn validate_action(action: &str, argument: &str) -> Result<(), &'static str> {
    match action {
        "apply" | "start" | "stop" | "restart" | "reload" | "uci-apply" | "core-rollback"
        | "capture-recover" | "config-recover" | "profile-recover" => {}
        "check-updates" if argument.is_empty() => {}
        "luci-rollback" | "apply-rollback" if argument.is_empty() => {}
        "apply-prepare" => crate::product::Product::Apply.validate(argument)?,
        "apply-install" => crate::product::Product::Apply.validate(
            argument
                .strip_prefix("prepared:")
                .ok_or("invalid coordinator version")?,
        )?,
        "luci-prepare" => crate::product::Product::Luci.validate(argument)?,
        "luci-install" => crate::product::Product::Luci.validate(
            argument
                .strip_prefix("prepared:")
                .ok_or("invalid LuCI version")?,
        )?,
        "core-prepare" => crate::product::Product::Core.validate(argument)?,
        "core-install" => crate::product::Product::Core
            .validate(argument.strip_prefix("prepared:").unwrap_or(argument))?,
        "subscription" | "subscription-rollback" => {
            if argument.is_empty()
                || !argument
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err("invalid subscription section");
            }
        }
        "profile-write" | "profile-create" | "profile-delete" => {
            if argument.is_empty()
                || argument.starts_with('.')
                || argument.contains("..")
                || argument.ends_with(".conf.conf")
                || !argument
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err("invalid Profile name");
            }
            if !argument.ends_with(".conf") {
                return Err("Profile name must end in .conf");
            }
        }
        _ => return Err("unsupported apply action"),
    }
    Ok(())
}
