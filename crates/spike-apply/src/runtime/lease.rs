use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn read_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok(file)
}

pub(crate) fn read_line(path: &Path) -> io::Result<String> {
    let mut contents = String::new();
    read_regular(path)?
        .take(4097)
        .read_to_string(&mut contents)?;
    if contents.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "owner record is too large",
        ));
    }
    contents.truncate(contents.trim_end_matches('\n').len());
    Ok(contents)
}

pub(crate) fn lock(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: file owns a valid descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn shared_probe(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: file owns a valid descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn legacy_is_live(owner: &Path) -> bool {
    if fs::symlink_metadata(owner.join("lease")).is_ok() {
        return false;
    }
    read_line(&owner.join("pid"))
        .ok()
        .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 0)
        .is_some_and(|pid| {
            // SAFETY: a positive PID and signal 0 only query process existence.
            unsafe { libc::kill(pid, 0) == 0 }
        })
}

pub(crate) fn is_live(run: &Path) -> bool {
    match read_regular(&run.join("lifecycle.lock")) {
        Ok(file) if shared_probe(&file).is_err() => return true,
        Err(error) if error.kind() != io::ErrorKind::NotFound => return true,
        _ => {}
    }
    legacy_is_live(&run.join("lock"))
}

pub(crate) fn owns_live_lease(run: &Path, id: &str) -> bool {
    let owner_id = run.join("lock/operation_id");
    let matches = || read_line(&owner_id).is_ok_and(|owner| owner == id);
    matches() && is_live(run) && matches()
}

pub(crate) struct Lease<'a> {
    file: File,
    run: &'a Path,
    id: &'a str,
    owner: bool,
}

impl<'a> Lease<'a> {
    pub(crate) fn acquire(run: &'a Path, id: &'a str) -> io::Result<Self> {
        Self::acquire_inner(run, id, false)
    }

    fn acquire_inner(run: &'a Path, id: &'a str, legacy: bool) -> io::Result<Self> {
        use crate::private_file::{directory, remove, sibling_write};

        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(run.join("lifecycle.lock"))?;
        let file = if file.as_raw_fd() < 3 {
            // SAFETY: `file` owns a valid open descriptor; F_DUPFD_CLOEXEC returns
            // a fresh descriptor >= 3 so inherited stdio never collides with the lease.
            let duplicated = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if duplicated == -1 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `duplicated` is a newly created owned descriptor.
            unsafe { File::from_raw_fd(duplicated) }
        } else {
            file
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lifecycle lock",
            ));
        }
        lock(&file)?;
        let owner = run.join("lock");
        match fs::symlink_metadata(&owner) {
            Ok(metadata) if !metadata.is_dir() => return Err(io::ErrorKind::InvalidData.into()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if legacy
            && (owner.join("lease").symlink_metadata().is_ok()
                || read_line(&owner.join("operation_id")).as_deref().ok() != Some(id))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if legacy_is_live(&owner) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        remove(&owner)?;
        let result = (|| {
            directory(&owner)?;
            sibling_write(&owner.join("operation_id"), format!("{id}\n").as_bytes())?;
            sibling_write(
                &owner.join("pid"),
                format!("{}\n", std::process::id()).as_bytes(),
            )?;
            sibling_write(&owner.join("lease"), b"1\n")
        })();
        if result.is_err() {
            let _ = remove(&owner);
        }
        result?;
        Ok(Self {
            file,
            run,
            id,
            owner: true,
        })
    }

    pub(crate) fn claim(run: &'a Path, id: &'a str) -> io::Result<Self> {
        let owner = run.join("lock");
        if !fs::symlink_metadata(&owner)?.is_dir() || read_line(&owner.join("operation_id"))? != id
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(file) = take_inherited_file(run, inherited_fd().unwrap_or(3))? {
            let lease = Self {
                file,
                run,
                id,
                owner: true,
            };
            crate::private_file::sibling_write(
                &owner.join("pid"),
                format!("{}\n", std::process::id()).as_bytes(),
            )?;
            return Ok(lease);
        }
        Self::acquire_inner(run, id, true)
    }

    pub(crate) fn pass_to(&self, command: &mut std::process::Command) {
        use std::os::unix::process::CommandExt;

        let fd = self.file.as_raw_fd();
        command.env("SPIKE_APPLY_LEASE_FD", fd.to_string());
        // SAFETY: the child runs only async-signal-safe syscalls before exec; the
        // parent keeps file alive for spawn. Use the same descriptor to avoid
        // clobbering process setup descriptors allocated by Command.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    pub(crate) fn handoff(mut self) {
        self.owner = false;
    }
}

fn inherited_fd() -> Option<RawFd> {
    std::env::var("SPIKE_APPLY_LEASE_FD")
        .ok()
        .and_then(|fd| fd.parse().ok())
        .filter(|fd| *fd >= 3)
}

fn take_inherited_file(run: &Path, fd: RawFd) -> io::Result<Option<File>> {
    // SAFETY: fcntl validates the descriptor and returns a uniquely owned duplicate.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Ok(None);
    }
    // SAFETY: fcntl returned a fresh descriptor.
    let file = unsafe { File::from_raw_fd(duplicate) };
    if !inode_matches(run, &file) {
        return Ok(None);
    }
    lock(&file)?;
    // SAFETY: this is the inherited lifecycle descriptor. The CLOEXEC duplicate
    // keeps the same open file description alive.
    unsafe { libc::close(fd) };
    Ok(Some(file))
}

pub(crate) fn supervise(run: &Path, mut args: impl Iterator<Item = OsString>) -> io::Result<u8> {
    let fd = inherited_fd().ok_or(io::ErrorKind::PermissionDenied)?;
    let _lease = take_inherited_file(run, fd)?.ok_or(io::ErrorKind::PermissionDenied)?;
    let program = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    // Keep the lease while waiting for the helper to exit after group SIGTERM.
    // A caught disposition is reset on exec, so the helper handles SIGTERM normally.
    extern "C" fn wait_for_helper(_: libc::c_int) {}
    // SAFETY: the handler touches no state and calls no functions.
    if unsafe {
        libc::signal(
            libc::SIGTERM,
            wait_for_helper as *const () as libc::sighandler_t,
        )
    } == libc::SIG_ERR
    {
        return Err(io::Error::last_os_error());
    }
    let status = std::process::Command::new(program)
        .args(args)
        .env_remove("SPIKE_APPLY_LEASE_FD")
        .status()?;
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8)
}

fn inode_matches(run: &Path, file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(expected) = read_regular(&run.join("lifecycle.lock")).and_then(|file| file.metadata())
    else {
        return false;
    };
    file.metadata().is_ok_and(|actual| {
        actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino()
    })
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let owner = self.run.join("lock");
        if self.owner
            && inode_matches(self.run, &self.file)
            && read_line(&owner.join("operation_id")).is_ok_and(|id| id == self.id)
        {
            let _ = fs::remove_dir_all(owner);
        }
        // Close this descriptor only; LOCK_UN would release inherited copies too.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn a_child_keeps_the_same_open_file_description_after_handoff() {
        let root = tempfile::tempdir().unwrap();
        let run = root.path();
        let lease = Lease::acquire(run, "100-1").unwrap();
        let mut command = Command::new("sh");
        // The pipe keeps the test child parked until its parent closes it.
        command.args(["-c", "read line"]).stdin(Stdio::piped());
        lease.pass_to(&mut command);
        let mut child = command.spawn().unwrap();
        lease.handoff();

        let busy = Lease::acquire(run, "100-2").err().map(|error| error.kind());
        let live = owns_live_lease(run, "100-1");
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert_eq!(busy, Some(io::ErrorKind::WouldBlock));
        assert!(live);
        // Another test can be between fork and exec with a transient copy;
        // a shared lock is granted once every copy has closed.
        let probe = File::open(run.join("lifecycle.lock")).unwrap();
        let (released, release) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            probe.lock_shared().unwrap();
            drop(probe);
            released.send(()).unwrap();
        });
        release
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("lease remained held after child exit");
        assert!(!owns_live_lease(run, "100-1"));
        let next = Lease::acquire(run, "100-2").unwrap();
        assert!(owns_live_lease(run, "100-2"));
        drop(next);
        assert!(run.join("lifecycle.lock").is_file());
        assert!(!run.join("lock").exists());
    }
}
