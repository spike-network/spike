use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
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
        Ok(file) if lock(&file).is_err() => return true,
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
