use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};

use serde_json::{Value, json};

use crate::lease::{self, Lease};
use crate::operation::{Paths, Record, Reply, ResultState, epoch, valid_id};
use crate::private_file::{remove, sibling_write};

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
            Ok(config) => format!("{}\n", crate::proof::sha256(config)?),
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
    if lease::read_line(&paths.run.join("lock/operation_id"))
        .as_deref()
        .ok()
        != Some(id)
        || !real_directory(&dir)
        || !dir.join("state.json").is_file()
    {
        return Reply::error(4, "operation is not active");
    }
    if !Record::read(&dir.join("state.json"), id).is_ok_and(|record| record.action == "uci-apply") {
        return Reply::error(4, "operation does not accept UCI confirmation");
    }
    if sibling_write(&dir.join("uci.confirmed"), b"").is_err() {
        return Reply::error(1, "UCI confirmation could not be recorded");
    }
    Reply::new(0, json!({"ok":true,"operation_id":id}))
}

pub(crate) fn run(paths: &Paths, id: &str, action: &str, argument: &str) -> u8 {
    if !valid_id(id) || watch_signals().is_err() {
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

    let host = crate::host::Host {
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
    let signal = SIGNAL.load(Ordering::Relaxed);
    if let Err(error) = result {
        if session.record.result == ResultState::Running {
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
    let _ = record.write(&state);
    let _ = remove(&dir.join("core"));
    scrub(&dir);
    if signal == 0 {
        u8::from(!success)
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

    crate::journal::discard_staging(&session.host.paths.state)
        .message("Cleaning up abandoned apply staging failed")?;
    if matches!(action, "core-install" | "core-rollback") {
        return crate::core_transition::run(session, action, argument);
    }
    if action == "config-recover" {
        return session.recover();
    }
    if action == "profile-recover" {
        return crate::profile::recover(session);
    }
    if !crate::journal::is_configuration(action)
        && !matches!(
            action,
            "profile-write" | "profile-delete" | "capture-recover"
        )
    {
        return Err("This action is not implemented by the Rust coordinator yet".into());
    }
    session
        .load()
        .message("Reading the applied configuration failed")?;
    if crate::proof::pending_subscription(session.host.paths, &session.baseline)
        .message("Pending subscription state could not be read; no new transition was started")?
    {
        return Err(
            "Pending subscription state finalization failed; no new transition was started".into(),
        );
    }
    match action {
        "capture-recover" => session.capture_recover(),
        "uci-apply" => session.uci_apply(),
        "profile-write" | "profile-delete" => {
            crate::profile::mutate(session, argument, action == "profile-delete")
        }
        _ => session.apply(action, None),
    }
}

fn real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

pub(crate) fn interrupted() -> bool {
    SIGNAL.load(Ordering::Relaxed) != 0
}

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn caught_signal(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

fn watch_signals() -> io::Result<()> {
    // SAFETY: zero is a valid initial representation of sigaction; the
    // handler only stores to a lock-free atomic and never touches worker state.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = caught_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn prune(paths: &Paths, current: &str) {
    let journal = paths.state.join("configuration-recovery");
    let source = lease::read_line(&journal.join("operation-id")).ok();
    let settled = lease::read_regular(&journal.join("settled.json"))
        .ok()
        .and_then(|file| serde_json::from_reader::<_, Value>(file).ok())
        .and_then(|value| value["operation_id"].as_str().map(str::to_owned));
    let mut retained = 0;
    for id in paths.operation_ids().unwrap_or_default() {
        if id == current || source.as_deref() == Some(&id) || settled.as_deref() == Some(&id) {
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
        "core-install" => {
            if !release_version(argument) {
                return Err("invalid Core version");
            }
            let channel: String = Command::new("uci")
                .args(["-q", "get", "spike.main.core_release_channel"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map_or_else(
                    || "stable".into(),
                    |output| {
                        String::from_utf8_lossy(&output.stdout)
                            .trim_end_matches('\n')
                            .into()
                    },
                );
            match channel.as_str() {
                "stable" if argument.contains(['-', '+']) => {
                    return Err("stable channel requires a stable Core version");
                }
                "beta" if argument.contains('+') => {
                    return Err("beta channel does not accept build metadata");
                }
                "stable" | "beta" | "manual" => {}
                _ => return Err("invalid Core release channel"),
            }
        }
        "subscription" | "subscription-rollback" => {
            if argument.is_empty()
                || !argument
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err("invalid subscription section");
            }
        }
        "profile-write" | "profile-delete" => {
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

pub(crate) fn release_version(version: &str) -> bool {
    let suffix = |suffix: &str| {
        suffix
            .split(['.', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    };
    let version = match version.split_once('+') {
        Some((version, metadata)) if suffix(metadata) => version,
        Some(_) => return false,
        None => version,
    };
    let version = match version.split_once('-') {
        Some((version, prerelease)) if suffix(prerelease) => version,
        Some(_) => return false,
        None => version,
    };
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}
