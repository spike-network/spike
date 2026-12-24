//! Ownership and acknowledged exit of connector child processes.

use anyhow::{Result, bail, ensure};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::Notify;

#[cfg(windows)]
mod windows;

const MAX_EDITOR_CHILDREN: usize = 64;

pub(crate) struct ChildExitCleanup {
    action: Option<Box<dyn FnOnce() -> std::io::Result<()> + Send + Sync>>,
    unstarted: bool,
    owner: Option<Arc<crate::runtime::dns::ConnectorDnsContext>>,
}

impl ChildExitCleanup {
    pub(crate) fn new(
        action: impl FnOnce() -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            action: Some(Box::new(action)),
            unstarted: true,
            owner: crate::runtime::dns::ConnectorDnsContext::current(),
        }
    }

    fn defer(&mut self) {
        self.unstarted = false;
    }

    fn run(mut self) -> bool {
        let action = self.action.take().expect("owned child cleanup");
        let result = self.execute(action);
        if let Err(error) = result {
            if let Some(owner) = &self.owner {
                owner.mark_child_cleanup_failed();
            }
            tracing::warn!(%error, "connector child resource cleanup failed");
            false
        } else {
            true
        }
    }

    fn execute(&self, action: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
        if let Some(owner) = &self.owner {
            owner.verify_child_storage()?;
        }
        action()
    }
}

impl Drop for ChildExitCleanup {
    fn drop(&mut self) {
        if self.unstarted
            && let Some(action) = self.action.take()
            && let Err(error) = self.execute(action)
        {
            if let Some(owner) = &self.owner {
                owner.mark_child_cleanup_failed();
            }
            tracing::warn!(%error, "unstarted connector child resource cleanup failed");
        }
    }
}

fn finish_child_cleanups(cleanups: Vec<ChildExitCleanup>) -> bool {
    let mut complete = true;
    for cleanup in cleanups {
        complete &= cleanup.run();
    }
    complete
}

#[derive(Default)]
struct ExitState {
    closed: bool,
    active: usize,
    failed: bool,
}

#[derive(Default)]
struct ExitSignal {
    state: Mutex<ExitState>,
    changed: Notify,
}

#[derive(Default)]
pub(crate) struct ChildExitTracker {
    exit: Arc<ExitSignal>,
    storage: Option<crate::runtime::ProxyEditorStorageLease>,
}

impl ChildExitTracker {
    pub(super) fn verify_storage(&self) -> std::io::Result<()> {
        if let Some(storage) = &self.storage {
            storage.verify_paths().map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    pub(super) fn with_storage(storage: Option<crate::runtime::ProxyEditorStorageLease>) -> Self {
        Self {
            storage,
            ..Self::default()
        }
    }

    pub(super) fn mark_failed(&self) {
        self.exit
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed = true;
        if let Some(storage) = &self.storage {
            storage.mark_failed();
        }
        self.exit.changed.notify_waiters();
    }

    pub(super) fn register(self: &Arc<Self>) -> Result<ChildLease> {
        if let Some(storage) = &self.storage {
            storage.verify()?;
        }
        let mut state = self.exit.state.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(!state.closed, "Editor child process scope is closed");
        ensure!(
            !state.failed,
            "Editor child process retirement was not acknowledged"
        );
        ensure!(
            state.active < MAX_EDITOR_CHILDREN,
            "Editor child process limit reached"
        );
        state.active += 1;
        Ok(ChildLease {
            tracker: Some(Arc::clone(self)),
        })
    }

    pub(super) fn close(&self) {
        self.exit
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
    }

    #[cfg(test)]
    pub(crate) async fn close_and_wait(&self, timeout: Duration) -> Result<()> {
        self.close_and_wait_inner(timeout).await
    }

    #[cfg(not(test))]
    pub(super) async fn close_and_wait(&self, timeout: Duration) -> Result<()> {
        self.close_and_wait_inner(timeout).await
    }

    async fn close_and_wait_inner(&self, timeout: Duration) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Child retirement timeout must be greater than zero and at most 30 seconds"
        );
        self.close();
        let wait = async {
            loop {
                let changed = self.exit.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let state = self.exit.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.failed {
                        bail!("Editor child process retirement was not acknowledged");
                    }
                    if state.active == 0 {
                        return Ok(());
                    }
                }
                changed.await;
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| anyhow::anyhow!("Editor child process retirement timed out"))?
    }
}

pub(crate) struct ChildLease {
    tracker: Option<Arc<ChildExitTracker>>,
}

impl ChildLease {
    fn complete(mut self, acknowledged: bool) {
        self.finish(acknowledged);
    }

    fn finish(&mut self, acknowledged: bool) {
        let Some(tracker) = self.tracker.take() else {
            return;
        };
        if !acknowledged {
            tracker.mark_failed();
        }
        // Release the storage lease before a waiter can observe this exit.
        let exit = Arc::clone(&tracker.exit);
        drop(tracker);
        let mut state = exit.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active -= 1;
        state.failed |= !acknowledged;
        drop(state);
        exit.changed.notify_waiters();
    }
}

impl Drop for ChildLease {
    fn drop(&mut self) {
        self.finish(false);
    }
}

pub(crate) struct ManagedChild {
    child: Option<Child>,
    process_group_id: Option<i32>,
    lease: Option<ChildLease>,
    cleanups: Vec<ChildExitCleanup>,
    #[cfg(windows)]
    job: Option<windows::ChildJob>,
}

impl ManagedChild {
    pub(crate) fn spawn(command: &mut Command, process_group: bool) -> Result<Self> {
        Self::spawn_with_cleanup(command, process_group, Vec::new())
    }

    pub(crate) fn spawn_with_cleanup(
        command: &mut Command,
        process_group: bool,
        mut cleanups: Vec<ChildExitCleanup>,
    ) -> Result<Self> {
        let context = crate::runtime::dns::ConnectorDnsContext::current();
        let lease = match context
            .as_ref()
            .map(|context| context.register_child())
            .transpose()
        {
            Ok(lease) => lease,
            Err(error) => {
                if !finish_child_cleanups(cleanups)
                    && let Some(context) = context
                {
                    context.mark_child_cleanup_failed();
                }
                return Err(error);
            }
        };
        #[cfg(windows)]
        command.creation_flags(windows::CREATION_FLAGS);
        match command.spawn() {
            Ok(child) => {
                for cleanup in &mut cleanups {
                    cleanup.defer();
                }
                let process_group_id = process_group
                    .then(|| child.id().and_then(|id| i32::try_from(id).ok()))
                    .flatten();
                #[cfg_attr(not(windows), allow(unused_mut))]
                let mut managed = Self {
                    child: Some(child),
                    process_group_id,
                    lease,
                    cleanups,
                    #[cfg(windows)]
                    job: None,
                };
                // A child that cannot be contained is still suspended; dropping
                // it terminates and reaps it like any other owned child.
                #[cfg(windows)]
                {
                    managed.job = Some(
                        windows::ChildJob::contain(&managed)
                            .map_err(anyhow::Error::from)
                            .map_err(|error| error.context("contain child process in a job"))?,
                    );
                }
                Ok(managed)
            }
            Err(error) => {
                let complete = finish_child_cleanups(cleanups);
                if let Some(lease) = lease {
                    lease.complete(complete);
                }
                Err(error.into())
            }
        }
    }
}

impl Deref for ManagedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        self.child.as_ref().expect("owned child")
    }
}

impl DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("owned child")
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Closing the job terminates the child and everything it started.
        #[cfg(windows)]
        drop(self.job.take());
        if let Some(child) = self.child.take() {
            terminate_owned_child(
                child,
                self.process_group_id,
                self.lease.take(),
                std::mem::take(&mut self.cleanups),
            );
        }
    }
}

pub(crate) trait ManagedCommandExt {
    async fn managed_output(&mut self) -> Result<std::process::Output>;
    async fn managed_output_with_cleanup(
        &mut self,
        cleanups: Vec<ChildExitCleanup>,
    ) -> Result<std::process::Output>;
}

impl ManagedCommandExt for Command {
    async fn managed_output(&mut self) -> Result<std::process::Output> {
        self.managed_output_with_cleanup(Vec::new()).await
    }

    async fn managed_output_with_cleanup(
        &mut self,
        cleanups: Vec<ChildExitCleanup>,
    ) -> Result<std::process::Output> {
        use std::process::Stdio;
        self.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ManagedChild::spawn_with_cleanup(self, false, cleanups)?;
        let mut stdout = child.stdout.take().expect("piped child stdout");
        let mut stderr = child.stderr.take().expect("piped child stderr");
        let read_stdout = async {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        };
        let read_stderr = async {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).await?;
            Ok::<_, std::io::Error>(bytes)
        };
        let (status, stdout, stderr) = tokio::try_join!(child.wait(), read_stdout, read_stderr)?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }
}

fn terminate_owned_child(
    mut child: tokio::process::Child,
    process_group_id: Option<i32>,
    lease: Option<ChildLease>,
    cleanups: Vec<ChildExitCleanup>,
) {
    #[cfg(unix)]
    if child.id().is_some()
        && let Some(process_group_id) = process_group_id
    {
        // The child remains owned until the reaper observes its exit, so the
        // PID/PGID cannot be reused before this group signal is issued.
        unsafe {
            libc::kill(-process_group_id, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = process_group_id;
    let _ = child.start_kill();

    let job = ChildReapJob {
        child,
        lease,
        cleanups,
    };
    match child_reaper().try_send(job) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(job))
        | Err(std::sync::mpsc::TrySendError::Disconnected(job)) => {
            let _ = std::thread::Builder::new()
                .name("spike-child-reaper-overflow".into())
                .spawn(move || reap_child_blocking(job));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_child_parent_death_signal(command: &mut tokio::process::Command) {
    use std::os::unix::process::CommandExt;

    let parent_pid = i32::try_from(std::process::id()).expect("process ID fits Linux pid_t");
    // SAFETY: the closure only invokes async-signal-safe Linux syscalls between
    // fork and exec. Checking the parent after prctl closes the race where Spike
    // exits before the child installs its parent-death signal.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn configure_child_parent_death_signal(_command: &mut tokio::process::Command) {}

struct ChildReapJob {
    child: tokio::process::Child,
    lease: Option<ChildLease>,
    cleanups: Vec<ChildExitCleanup>,
}

fn child_reaper() -> &'static std::sync::mpsc::SyncSender<ChildReapJob> {
    static REAPER: std::sync::OnceLock<std::sync::mpsc::SyncSender<ChildReapJob>> =
        std::sync::OnceLock::new();
    REAPER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::sync_channel(128);
        std::thread::Builder::new()
            .name("spike-child-reaper".into())
            .spawn(move || {
                while let Ok(child) = receiver.recv() {
                    reap_child_blocking(child);
                }
            })
            .expect("spawn child reaper thread");
        sender
    })
}

fn reap_child_blocking(mut job: ChildReapJob) {
    for _ in 0..100 {
        if acknowledge_child_exit(&mut job) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A caller's bounded retirement wait may expire, but ownership must not.
    // Move a slow exit off the shared queue and retain its receipt until wait
    // actually observes termination (or fails visibly).
    let _ = std::thread::Builder::new()
        .name("spike-child-reaper-slow".into())
        .spawn(move || {
            while !acknowledge_child_exit(&mut job) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
}

fn acknowledge_child_exit(job: &mut ChildReapJob) -> bool {
    match job.child.try_wait() {
        Ok(Some(_)) => {
            let complete = finish_child_cleanups(std::mem::take(&mut job.cleanups));
            if let Some(lease) = job.lease.take() {
                lease.complete(complete);
            }
            true
        }
        Err(error) => {
            tracing::warn!(%error, "connector child exit was not acknowledged");
            true
        }
        Ok(None) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::dns::ConnectorDnsContext;

    #[cfg(unix)]
    #[tokio::test]
    async fn child_termination_is_handed_off_without_waiting() {
        let child = tokio::process::Command::new("sh")
            .args(["-c", "sleep 10"])
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let (reaped, reaped_on) = std::sync::mpsc::channel();
        let cleanup = ChildExitCleanup::new(move || {
            let _ = reaped.send(std::thread::current().id());
            Ok(())
        });
        terminate_owned_child(child, None, None, vec![cleanup]);

        // Exit cleanups run right after the wait, so their thread is the
        // one that collected the child.
        let reaper = reaped_on
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("child reaper did not collect process {pid}"));
        assert_ne!(reaper, std::thread::current().id());
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[cfg(unix)]
    #[test]
    fn editor_storage_cleanup_failure_still_runs_other_owned_actions() {
        use crate::runtime::ProxyEditorStorage;
        use crate::runtime::editor_storage::tests::Fixture;
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let context = ConnectorDnsContext::new_with_storage(None, Some(owner.lease().unwrap()));
        let cleaned = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&cleaned);
        context.scope_blocking(|| {
            let actions = vec![
                ChildExitCleanup::new(|| Err(std::io::Error::other("mock cleanup failure"))),
                ChildExitCleanup::new(move || {
                    observed.store(true, Ordering::Release);
                    Ok(())
                }),
            ];
            assert!(!finish_child_cleanups(actions));
        });
        assert!(cleaned.load(Ordering::Acquire));
        drop(context);
        assert!(owner.cleanup().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn editor_storage_child_cleanup_preserves_a_replaced_path() {
        use crate::runtime::ProxyEditorStorage;
        use crate::runtime::editor_storage::tests::Fixture;
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let cache = lease.directories().cache_dir.clone();
        let context = ConnectorDnsContext::new_with_storage(None, Some(lease));
        let sentinel = cache.join("mock-resource");
        let cleanup_path = sentinel.clone();
        let cleanup = context
            .scope_blocking(|| ChildExitCleanup::new(move || std::fs::remove_file(&cleanup_path)));
        let moved = cache.with_file_name("held-cache");
        std::fs::rename(&cache, &moved).unwrap();
        crate::runtime::directories::ensure_private_directory(&cache).unwrap();
        std::fs::write(&sentinel, b"preserve-foreign").unwrap();
        assert!(context.children.register().is_err());
        drop(cleanup);
        drop(context);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve-foreign");
        assert!(owner.cleanup().is_err());
        assert!(owner.lease().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_storage_child_tracker_retains_lease_until_exit_acknowledgement() {
        use crate::runtime::ProxyEditorStorage;
        use crate::runtime::editor_storage::tests::Fixture;
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let context = ConnectorDnsContext::new_with_storage(None, Some(owner.lease().unwrap()));
        let tracker = Arc::clone(&context.children);
        let child = context
            .scope(async {
                let mut command = Command::new("/bin/sh");
                command.arg("-c").arg("read mock_input");
                command.stdin(std::process::Stdio::piped());
                ManagedChild::spawn(&mut command, false).unwrap()
            })
            .await;
        drop(context);
        assert!(owner.cleanup().is_err());
        drop(child);
        tracker
            .close_and_wait(Duration::from_secs(3))
            .await
            .unwrap();
        assert!(owner.cleanup().is_err());
        drop(tracker);
        owner.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_storage_lost_child_receipt_permanently_prevents_cleanup() {
        use crate::runtime::ProxyEditorStorage;
        use crate::runtime::editor_storage::tests::Fixture;
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let tracker = Arc::new(ChildExitTracker::with_storage(Some(owner.lease().unwrap())));
        let receipt = tracker.register().unwrap();
        drop(receipt);
        drop(tracker);
        assert!(owner.cleanup().is_err());
        assert!(owner.lease().is_err());
    }

    #[tokio::test]
    async fn cleanup_failure_does_not_skip_remaining_resources() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let context = ConnectorDnsContext::new(None);
        let cleaned = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&cleaned);
        context
            .scope(async {
                let cleanups = vec![
                    ChildExitCleanup::new(|| Err(std::io::Error::other("mock cleanup failure"))),
                    ChildExitCleanup::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }),
                ];
                let mut command = Command::new("/nonexistent-mock-child.example.test");
                assert!(ManagedChild::spawn_with_cleanup(&mut command, false, cleanups).is_err());
            })
            .await;
        assert_eq!(cleaned.load(Ordering::SeqCst), 1);
        assert!(
            context
                .children
                .close_and_wait(Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lost_exit_receipt_preserves_deferred_resources() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let context = ConnectorDnsContext::new(None);
        let cleaned = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&cleaned);
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "exit 0"]);
                let mut child = ManagedChild::spawn_with_cleanup(
                    &mut command,
                    false,
                    vec![ChildExitCleanup::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })],
                )
                .unwrap();
                child.wait().await.unwrap();
                // Simulate losing the reaper job, with the mock process already
                // collected so this fault fixture cannot leave a live child.
                drop(ChildReapJob {
                    child: child.child.take().unwrap(),
                    lease: child.lease.take(),
                    cleanups: std::mem::take(&mut child.cleanups),
                });
            })
            .await;
        assert_eq!(cleaned.load(Ordering::SeqCst), 0);
        assert!(
            context
                .children
                .close_and_wait(Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn contained_children_run_and_report_their_exit() {
        let context = ConnectorDnsContext::new(None);
        context
            .scope(async {
                let output = Command::new("cmd")
                    .args(["/d", "/c", "echo mock-stdout& exit 7"])
                    .managed_output()
                    .await
                    .unwrap();
                assert_eq!(output.status.code(), Some(7));
                assert_eq!(output.stdout, b"mock-stdout\r\n");
                let mut command = Command::new("cmd");
                command
                    .args(["/d", "/c", "ping -n 30 127.0.0.1 >NUL"])
                    .stdin(std::process::Stdio::null());
                let mut child = ManagedChild::spawn(&mut command, true).unwrap();
                assert!(child.try_wait().unwrap().is_none());
                drop(child);
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_output_preserves_streams_and_nonzero_exit_status() {
        let context = ConnectorDnsContext::new(None);
        context
            .scope(async {
                let output = Command::new("sh")
                    .args(["-c", "printf mock-stdout; printf mock-stderr >&2; exit 7"])
                    .managed_output()
                    .await
                    .unwrap();
                assert_eq!(output.status.code(), Some(7));
                assert_eq!(output.stdout, b"mock-stdout");
                assert_eq!(output.stderr, b"mock-stderr");
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_output_still_waits_for_child_exit() {
        let context = ConnectorDnsContext::new(None);
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "exec sleep 10"]);
                let mut output = Box::pin(command.managed_output());
                assert!(
                    futures_util::poll!(output.as_mut()).is_pending(),
                    "mock command exited early"
                );
                assert_eq!(context.children.exit.state.lock().unwrap().active, 1);
                drop(output);
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_reaper_keeps_ownership_after_retirement_timeout() {
        let context = ConnectorDnsContext::new(None);
        let mut child = None;
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "exec sleep 2"]);
                child = Some(ManagedChild::spawn(&mut command, false).unwrap());
            })
            .await;
        let mut child = child.unwrap();
        let pid = child.id().unwrap() as i32;
        // Exercise the slow-observation path without issuing the normal kill.
        let job = ChildReapJob {
            child: child.child.take().unwrap(),
            lease: child.lease.take(),
            cleanups: std::mem::take(&mut child.cleanups),
        };
        let reaper = std::thread::spawn(move || reap_child_blocking(job));
        assert!(
            context
                .children
                .close_and_wait(Duration::from_millis(1200))
                .await
                .is_err()
        );
        context
            .children
            .close_and_wait(Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        reaper.join().unwrap();
    }

    #[tokio::test]
    async fn acknowledged_exit_releases_tracker_before_waiters_observe_it() {
        let tracker = Arc::new(ChildExitTracker::default());
        let mut lease = tracker.register().unwrap();
        // A reaper finishes the receipt before it drops it.
        lease.finish(true);
        tracker
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(Arc::strong_count(&tracker), 1);
        drop(lease);
    }

    #[tokio::test]
    async fn retirement_waits_for_acknowledgement_and_closes_admission() {
        let tracker = Arc::new(ChildExitTracker::default());
        let lease = tracker.register().unwrap();
        assert!(
            tracker
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        assert!(tracker.register().is_err());
        lease.complete(true);
        tracker
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        tracker
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn lost_or_failed_receipts_never_authorize_storage_removal() {
        for acknowledge in [false, true] {
            let tracker = Arc::new(ChildExitTracker::default());
            let lease = tracker.register().unwrap();
            if acknowledge {
                lease.complete(false);
            } else {
                drop(lease);
            }
            assert!(tracker.register().is_err());
            assert!(
                tracker
                    .close_and_wait(Duration::from_secs(1))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn child_admission_is_bounded_and_invalid_deadlines_do_not_close_it() {
        let tracker = Arc::new(ChildExitTracker::default());
        assert!(tracker.close_and_wait(Duration::ZERO).await.is_err());
        assert!(
            tracker
                .close_and_wait(Duration::from_secs(31))
                .await
                .is_err()
        );
        let leases: Vec<_> = (0..MAX_EDITOR_CHILDREN)
            .map(|_| tracker.register().unwrap())
            .collect();
        assert!(tracker.register().is_err());
        for lease in leases {
            lease.complete(true);
        }
        tracker
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_child_is_reaped_after_parent_scope_exits() {
        let context = ConnectorDnsContext::new(None);
        let mut child = None;
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "exec sleep 10"]);
                child = Some(ManagedChild::spawn(&mut command, false).unwrap());
            })
            .await;
        let pid = child.as_ref().unwrap().id().unwrap() as i32;
        assert!(
            context
                .children
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        drop(child);
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "exit 0"]);
                let error = ManagedChild::spawn(&mut command, false).err().unwrap();
                assert!(error.to_string().contains("scope is closed"));
            })
            .await;
    }

    #[tokio::test]
    async fn failed_spawn_releases_reservation_and_scopes_are_independent() {
        let first = ConnectorDnsContext::new(None);
        let second = ConnectorDnsContext::new(None);
        first
            .scope(async {
                let mut command = Command::new("/nonexistent-mock-child.example.test");
                assert!(ManagedChild::spawn(&mut command, false).is_err());
            })
            .await;
        first
            .children
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        let lease = second.children.register().unwrap();
        assert!(
            second
                .children
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        lease.complete(true);
        second
            .children
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }
}
