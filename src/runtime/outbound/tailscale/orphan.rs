//! Stops daemons left running by a host that died.
//!
//! Linux daemons die with their host, Android daemons with the app's process
//! group, which the system kills when the app dies, and Windows daemons with
//! the job that contains them. macOS has no parent-death signal, so a daemon
//! reparented to launchd keeps serving its state, and keeps a registered
//! identity's inherited writer lock, until it is stopped.

use std::ffi::OsStr;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

/// Stops orphaned `daemon` processes whose `--statedir` is `abandoned`.
pub(super) async fn reclaim(daemon: &OsStr, abandoned: impl Fn(&Path) -> bool) {
    #[cfg(target_os = "macos")]
    {
        let Some(executable) = resolve_executable(daemon) else {
            return;
        };
        let uid = unsafe { libc::getuid() };
        let orphans: Vec<i32> = crate::runtime::process::list_pids()
            .unwrap_or_default()
            .into_iter()
            .filter(|&pid| {
                orphaned(pid, uid)
                    && executable_path(pid).as_deref() == Some(executable.as_path())
                    && state_directory(pid).is_some_and(|directory| abandoned(&directory))
            })
            .collect();
        for pid in orphans {
            stop(pid).await;
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (daemon, abandoned);
}

#[cfg(target_os = "macos")]
fn resolve_executable(daemon: &OsStr) -> Option<PathBuf> {
    let path = Path::new(daemon);
    if path.components().count() > 1 {
        return path.canonicalize().ok();
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter_map(|directory| directory.join(path).canonicalize().ok())
        .find(|candidate| candidate.is_file())
}

#[cfg(target_os = "macos")]
fn orphaned(pid: i32, uid: libc::uid_t) -> bool {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    written == size && info.pbi_ppid == 1 && info.pbi_uid == uid
}

#[cfg(target_os = "macos")]
fn executable_path(pid: i32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length =
        unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if length <= 0 {
        return None;
    }
    Path::new(OsStr::from_bytes(&buffer[..length as usize]))
        .canonicalize()
        .ok()
}

/// The `--statedir` argument of `pid`, read from `KERN_PROCARGS2`: argc, the
/// executable path, padding, then argv.
#[cfg(target_os = "macos")]
fn state_directory(pid: i32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut maximum: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let mut name = [libc::CTL_KERN, libc::KERN_ARGMAX];
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            2,
            (&raw mut maximum).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 || maximum <= 0 {
        return None;
    }
    let mut buffer = vec![0_u8; maximum as usize];
    let mut size = buffer.len();
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 || size < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    let rest = &buffer[4..size];
    let path_end = rest.iter().position(|&byte| byte == 0)?;
    let padding = rest[path_end..].iter().position(|&byte| byte != 0)?;
    rest[path_end + padding..]
        .split(|&byte| byte == 0)
        .take(usize::try_from(argc).unwrap_or(0))
        .find_map(|value| value.strip_prefix(b"--statedir="))
        .map(|value| PathBuf::from(OsStr::from_bytes(value)))
}

#[cfg(target_os = "macos")]
async fn stop(pid: i32) {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        if unsafe { libc::kill(pid, signal) } != 0 {
            return;
        }
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use crate::runtime::ProxyEditorStorage;
    use crate::runtime::editor_storage::tests::Fixture;
    use std::path::Path;

    /// Starts `daemon` through a shell that exits at once, reparenting it to
    /// launchd like a crashed host would.
    async fn orphan(daemon: &Path, state: &Path) -> i32 {
        let output = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("\"$0\" -f /dev/null \"$1\" </dev/null >/dev/null 2>&1 & echo $!")
            .arg(daemon)
            .arg(format!("--statedir={}", state.display()))
            .output()
            .await
            .unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn alive(pid: i32) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Waits until `pid` runs `executable`. The shell that started it returns
    /// before its background child has exec'd.
    fn wait_for_exec(pid: i32, executable: &Path) {
        let queue = unsafe { libc::kqueue() };
        assert!(queue >= 0);
        let mut change: libc::kevent = unsafe { std::mem::zeroed() };
        change.ident = pid as usize;
        change.filter = libc::EVFILT_PROC;
        change.flags = libc::EV_ADD | libc::EV_ONESHOT;
        change.fflags = libc::NOTE_EXEC;
        let registered =
            unsafe { libc::kevent(queue, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        assert_eq!(registered, 0, "orphan {pid} is gone");
        // An exec before the registration leaves no note but shows in the path.
        if super::executable_path(pid).as_deref() != Some(executable) {
            let mut event: libc::kevent = unsafe { std::mem::zeroed() };
            let bound = libc::timespec {
                tv_sec: 5,
                tv_nsec: 0,
            };
            let ready = unsafe { libc::kevent(queue, std::ptr::null(), 0, &mut event, 1, &bound) };
            assert_eq!(ready, 1, "orphan {pid} did not exec");
        }
        unsafe { libc::close(queue) };
        assert_eq!(super::executable_path(pid).as_deref(), Some(executable));
    }

    #[tokio::test]
    async fn stops_only_orphans_of_the_configured_daemon_on_abandoned_state() {
        let fixture = Fixture::new();
        let daemon = fixture.parent.join("mock-tailscaled");
        std::os::unix::fs::symlink("/usr/bin/tail", &daemon).unwrap();
        let state = fixture.parent.join("state");
        let other = fixture.parent.join("other-state");
        let mut storage = ProxyEditorStorage::create_temporary(&fixture.active).unwrap();
        let draft_state = storage.lease().unwrap().directories().state_dir.clone();
        let target = orphan(&daemon, &state).await;
        let draft = orphan(&daemon, &draft_state).await;
        let unrelated = orphan(&daemon, &other).await;
        let executable = daemon.canonicalize().unwrap();
        for pid in [target, draft, unrelated] {
            wait_for_exec(pid, &executable);
        }
        assert!(alive(target) && alive(draft) && alive(unrelated));

        let abandoned = |directory: &Path| {
            directory == state || ProxyEditorStorage::is_temporary_path(directory)
        };
        super::reclaim("/bin/cat".as_ref(), abandoned).await;
        assert!(alive(target) && alive(draft));
        super::reclaim(daemon.as_os_str(), abandoned).await;
        let stopped = !alive(target) && !alive(draft);
        let kept = alive(unrelated);
        unsafe { libc::kill(unrelated, libc::SIGKILL) };
        storage.cleanup().unwrap();
        assert!(stopped, "orphan on abandoned state kept running");
        assert!(kept, "orphan on another state was stopped");
    }
}
