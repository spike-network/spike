//! Process-wide panic capture for hosts that embed the core.
//!
//! A host calls [`install`] once with a directory it owns. From then on every
//! panic in the process, on any thread and in any tokio task, is recorded in
//! memory and in a crash report file, and the process is marked
//! [poisoned](is_poisoned). Tokio swallows task panics into `JoinError`, so
//! the hook, not the join result, is what keeps a panic from going unnoticed.
//!
//! A poisoned process stays poisoned. After a panic the core's globals (std
//! mutexes that now report poison, caches, listener registries) can be
//! half-updated, so the only supported recovery is to restart the host
//! process; see `docs/decisions/008-core-panic-isolation.md`. Each runtime
//! registered through [`watch`] is told about the first panic from a separate
//! thread, which publishes a `core.panicked` event and force-shuts the runtime
//! down so capture, tunnel and listeners stop instead of serving on.
//!
//! With `panic = "abort"` the hook still runs before the abort, so the crash
//! report survives for the next launch; only the in-process recovery needs
//! `panic = "unwind"`.

use crate::runtime::user_error::{UserError, codes};
use serde::Serialize;
use std::backtrace::Backtrace;
use std::panic::{AssertUnwindSafe, PanicHookInfo, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Version of the crash report JSON layout.
pub const CRASH_REPORT_SCHEMA_VERSION: u32 = 1;
/// Directory name created under the host directory passed to [`install`].
pub const CRASH_REPORT_DIR: &str = "crash-reports";
/// Reports kept per directory; older ones are removed after each write so a
/// host that crashes on every launch cannot fill its state directory.
pub const CRASH_REPORT_RETENTION: usize = 10;
/// Event kind published to the control event stream on the first panic.
pub const PANIC_EVENT_KIND: &str = "core.panicked";

/// The first panic of the process.
#[derive(Debug, Clone, Serialize)]
pub struct PanicReport {
    pub schema_version: u32,
    pub core_version: String,
    pub occurred_at_unix_ms: u64,
    pub process_id: u32,
    pub thread: String,
    pub message: String,
    /// `file:line:column` of the panic.
    pub location: Option<String>,
    pub backtrace: String,
    /// Where the report was written; absent when no directory was installed
    /// or the write failed. Not part of the file itself.
    #[serde(skip)]
    pub report_path: Option<PathBuf>,
}

type Listener = Arc<dyn Fn(&PanicReport) + Send + Sync>;

static POISONED: AtomicBool = AtomicBool::new(false);
static FIRST_CLAIMED: AtomicBool = AtomicBool::new(false);
static FIRST: OnceLock<PanicReport> = OnceLock::new();
static DIRECTORY: Mutex<Option<PathBuf>> = Mutex::new(None);
static LISTENERS: Mutex<Vec<(u64, Listener)>> = Mutex::new(Vec::new());
static NEXT_LISTENER: AtomicU64 = AtomicU64::new(1);
static HOOK: Once = Once::new();

fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// Installs the panic hook and sets where crash reports go: the host's state
/// or log directory. The hook is installed once per process and chains to the
/// hook that was active before; a later call only changes the directory.
pub fn install(directory: impl Into<PathBuf>) {
    *lock(&DIRECTORY) = Some(directory.into());
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // A panic inside the hook would abort the process.
            let _ = catch_unwind(AssertUnwindSafe(|| record(info)));
            previous(info);
        }));
    });
}

/// Whether any panic has been recorded since [`install`].
pub fn is_poisoned() -> bool {
    POISONED.load(Ordering::SeqCst)
}

/// Marks the process poisoned for a panic that was caught where no hook is
/// installed, such as an offline editor call. A no-op when the hook already
/// recorded it.
pub fn note_caught_panic() {
    POISONED.store(true, Ordering::SeqCst);
}

/// The first recorded panic.
pub fn first_panic() -> Option<&'static PanicReport> {
    FIRST.get()
}

/// `Ok` while the process is healthy, else the `core.poisoned` error.
pub fn ensure_healthy() -> anyhow::Result<()> {
    if is_poisoned() {
        Err(poisoned_error())
    } else {
        Ok(())
    }
}

/// The error for a call that was refused because the process is poisoned.
pub fn poisoned_error() -> anyhow::Error {
    anyhow::Error::new(with_report(UserError::new(&codes::CORE_POISONED)))
}

/// The error for the call that was running when a panic occurred.
pub fn panicked_error() -> anyhow::Error {
    anyhow::Error::new(with_report(UserError::new(&codes::CORE_PANICKED)))
}

fn with_report(error: UserError) -> UserError {
    let error = error.arg("restart", "process");
    match FIRST.get() {
        Some(report) => error
            .arg_opt(
                "report_path",
                report.report_path.as_deref().map(Path::display),
            )
            .arg_opt("location", report.location.as_deref()),
        None => error,
    }
}

/// Registration of a runtime with the panic hook; dropping it unregisters.
pub struct PanicWatch {
    id: u64,
}

impl Drop for PanicWatch {
    fn drop(&mut self) {
        lock(&LISTENERS).retain(|(id, _)| *id != self.id);
    }
}

/// Target that can react to a process panic when registered via [`watch`].
pub trait PanicWatchTarget: Clone + Send + Sync + 'static {
    fn on_core_panic(&self, report: &PanicReport);
}

/// Fails `control` when the process panics: publishes the `core.panicked`
/// event if the runtime is ready, then force-shuts it down. The work runs on a
/// separate thread because the panicking thread may still hold locks the
/// event log needs.
pub fn watch<C: PanicWatchTarget>(control: &C) -> PanicWatch {
    let control = control.clone();
    watch_with(Arc::new(move |report| {
        control.on_core_panic(report);
    }))
}

/// Registers an arbitrary reaction to the first panic. It runs once, on its
/// own thread; if the process is already poisoned it runs at once.
pub fn watch_with(listener: Listener) -> PanicWatch {
    let id = NEXT_LISTENER.fetch_add(1, Ordering::Relaxed);
    lock(&LISTENERS).push((id, Arc::clone(&listener)));
    if let Some(report) = FIRST.get() {
        run_listeners(report.clone(), vec![listener]);
    }
    PanicWatch { id }
}

fn claim_first(claimed: &AtomicBool) -> bool {
    !claimed.swap(true, Ordering::AcqRel)
}

fn record(info: &PanicHookInfo<'_>) {
    POISONED.store(true, Ordering::SeqCst);
    // Only the first panic is reported; later ones (including simultaneous
    // panics or panics in the reaction threads below) must not start another
    // round or race on report creation.
    if !claim_first(&FIRST_CLAIMED) {
        return;
    }
    let thread = std::thread::current();
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned());
    let mut report = PanicReport {
        schema_version: CRASH_REPORT_SCHEMA_VERSION,
        core_version: env!("CARGO_PKG_VERSION").to_owned(),
        occurred_at_unix_ms: unix_ms(),
        process_id: std::process::id(),
        thread: thread.name().unwrap_or("<unnamed>").to_owned(),
        message,
        location: info
            .location()
            .map(|at| format!("{}:{}:{}", at.file(), at.line(), at.column())),
        backtrace: Backtrace::force_capture().to_string(),
        report_path: None,
    };
    let directory = lock(&DIRECTORY).clone();
    if let Some(directory) = directory {
        report.report_path = write_report(&directory, &report).ok();
    }
    if FIRST.set(report.clone()).is_err() {
        return;
    }
    let listeners = lock(&LISTENERS)
        .iter()
        .map(|(_, listener)| Arc::clone(listener))
        .collect();
    run_listeners(report, listeners);
}

fn run_listeners(report: PanicReport, listeners: Vec<Listener>) {
    if listeners.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("spike-panic-response".into())
        .spawn(move || {
            for listener in listeners {
                let _ = catch_unwind(AssertUnwindSafe(|| listener(&report)));
            }
        });
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Writes `crash-reports/core-panic-<pid>-<unix ms>.json` under `directory`
/// through a private temporary file and a rename, so a reader never sees a
/// partial report. The file is `0600` on Unix; on Windows it inherits the
/// owner-only ACL of the user's application data directories.
fn write_report(directory: &Path, report: &PanicReport) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let directory = directory.join(CRASH_REPORT_DIR);
    create_private_dir(&directory)?;
    #[cfg(unix)]
    let dir_file = verify_private_dir(&directory)?;
    let name = format!(
        "core-panic-{}-{}.json",
        report.process_id, report.occurred_at_unix_ms
    );
    let path = directory.join(&name);
    let temporary = directory.join(format!(".{name}.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        let body = serde_json::to_vec_pretty(report).map_err(std::io::Error::other)?;
        file.write_all(&body)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result?;
    #[cfg(unix)]
    dir_file.sync_all()?;
    prune_reports(&directory, CRASH_REPORT_RETENTION);
    Ok(path)
}

/// Removes all but the `keep` newest reports. Best effort: a failure here
/// must not hide the report that was just written.
fn prune_reports(directory: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut reports: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("core-panic-") && name.ends_with(".json")
        })
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((modified, entry.path()))
        })
        .collect();
    if reports.len() <= keep {
        return;
    }
    reports.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    for (_, path) in reports.into_iter().skip(keep) {
        let _ = std::fs::remove_file(path);
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

#[cfg(unix)]
fn verify_private_dir(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = dir.metadata()?;
    // SAFETY: geteuid has no side effects or preconditions.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "crash report directory must be owner-only",
        ));
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The hook and flags are process-wide, so unit tests here only cover the
    // file writer; the end-to-end behaviour runs in its own process in
    // `crates/spike-ffi/tests/core_panic.rs`.
    #[test]
    fn report_file_is_complete_and_owner_only() {
        let root = std::env::temp_dir().join(format!("spike-panic-guard-{}", std::process::id()));
        let report = PanicReport {
            schema_version: CRASH_REPORT_SCHEMA_VERSION,
            core_version: "0.0.0".into(),
            occurred_at_unix_ms: 7,
            process_id: 1,
            thread: "t".into(),
            message: "boom".into(),
            location: Some("a.rs:1:2".into()),
            backtrace: String::new(),
            report_path: None,
        };
        let path = write_report(&root, &report).unwrap();
        assert_eq!(
            path,
            root.join(CRASH_REPORT_DIR).join("core-panic-1-7.json")
        );
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(json["message"], "boom");
        assert_eq!(json["location"], "a.rs:1:2");
        assert!(json.get("report_path").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn old_reports_beyond_the_retention_are_removed() {
        let root = std::env::temp_dir().join(format!("spike-panic-prune-{}", std::process::id()));
        let directory = root.join(CRASH_REPORT_DIR);
        create_private_dir(&directory).unwrap();
        for index in 0..CRASH_REPORT_RETENTION + 3 {
            std::fs::write(
                directory.join(format!("core-panic-1-{index:03}.json")),
                b"{}",
            )
            .unwrap();
        }
        std::fs::write(directory.join("unrelated.txt"), b"keep").unwrap();
        prune_reports(&directory, CRASH_REPORT_RETENTION);
        let mut names: Vec<String> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), CRASH_REPORT_RETENTION + 1);
        assert!(names.contains(&"unrelated.txt".to_owned()));
        assert!(!names.contains(&"core-panic-1-000.json".to_owned()));
        assert!(names.contains(&"core-panic-1-012.json".to_owned()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_report_preserves_existing_temp_file_and_enforces_private_dir() {
        let root = std::env::temp_dir().join(format!("spike-panic-harden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let directory = root.join(CRASH_REPORT_DIR);
        create_private_dir(&directory).unwrap();
        let report = PanicReport {
            schema_version: CRASH_REPORT_SCHEMA_VERSION,
            core_version: "0.0.0".into(),
            occurred_at_unix_ms: 9,
            process_id: 2,
            thread: "t".into(),
            message: "boom".into(),
            location: None,
            backtrace: String::new(),
            report_path: None,
        };
        let existing_tmp = directory.join(".core-panic-2-9.json.tmp");
        std::fs::write(&existing_tmp, b"keep-me").unwrap();
        let err = write_report(&root, &report).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing_tmp).unwrap(), b"keep-me");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::remove_file(&existing_tmp).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
            let err = write_report(&root, &report).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claim_first_succeeds_only_once_across_threads() {
        let flag = Arc::new(AtomicBool::new(false));
        let winners = Arc::new(AtomicU64::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let flag = Arc::clone(&flag);
                let winners = Arc::clone(&winners);
                std::thread::spawn(move || {
                    if claim_first(&flag) {
                        winners.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(winners.load(Ordering::Relaxed), 1);
    }
}
