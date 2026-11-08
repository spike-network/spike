//! Owner-only file checks shared by the private identity stores.
//!
//! On Unix this is plain POSIX metadata: `O_NOFOLLOW` opens, mode `0600`
//! files, `0700` directories and `flock`. On Windows the same checks read the
//! volume serial number and file index as the device and inode, and derive a
//! POSIX-style mode from the owner and DACL: an object only this user, SYSTEM
//! and Administrators can reach reads as `0600`/`0700`, one others may read
//! as `0644`/`0755` and one others may change as `0666`/`0777`. Opens never
//! follow a reparse point; the point itself is opened and reported as a
//! symbolic link, so every file or directory check rejects it.

use cap_std::fs::Dir;
use std::io;
use std::path::Path;
use std::time::SystemTime;

const FILE_TYPE: u32 = 0o170_000;
const REGULAR: u32 = 0o100_000;
const DIRECTORY: u32 = 0o040_000;

/// The metadata the identity stores compare across opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct Stat {
    len: u64,
    modified: Option<SystemTime>,
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    nlink: u64,
}

impl Stat {
    pub(in crate::runtime) fn is_file(&self) -> bool {
        self.mode & FILE_TYPE == REGULAR
    }

    pub(in crate::runtime) fn is_dir(&self) -> bool {
        self.mode & FILE_TYPE == DIRECTORY
    }

    pub(in crate::runtime) fn len(&self) -> u64 {
        self.len
    }

    pub(in crate::runtime) fn modified(&self) -> io::Result<SystemTime> {
        self.modified
            .ok_or_else(|| io::Error::other("Modification time unavailable"))
    }

    pub(in crate::runtime) fn dev(&self) -> u64 {
        self.dev
    }

    pub(in crate::runtime) fn ino(&self) -> u64 {
        self.ino
    }

    pub(in crate::runtime) fn mode(&self) -> u32 {
        self.mode
    }

    pub(in crate::runtime) fn uid(&self) -> u32 {
        self.uid
    }

    pub(in crate::runtime) fn nlink(&self) -> u64 {
        self.nlink
    }
}

/// Metadata of an open file or directory.
pub(in crate::runtime) trait Inspect {
    fn stat(&self) -> io::Result<Stat>;
}

/// Metadata of a directory entry itself, never the target of a link.
pub(in crate::runtime) trait InspectAt {
    fn stat_at<P: AsRef<Path>>(&self, name: P) -> io::Result<Stat>;
}

/// Open flags for the private stores.
pub(in crate::runtime) trait PrivateOpen {
    /// Never follow a final link; do not block on special files.
    fn no_follow(&mut self) -> &mut Self;
    /// Open a directory itself without following a link.
    fn directory(&mut self) -> &mut Self;
    /// Create new files readable only by their owner. On Windows a new file
    /// inherits its private parent's access instead.
    fn owner_only(&mut self) -> &mut Self;
}

#[cfg(unix)]
mod platform {
    use super::*;
    use cap_std::fs::{DirBuilder, DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
    use std::os::fd::AsRawFd;

    impl From<&cap_std::fs::Metadata> for Stat {
        fn from(metadata: &cap_std::fs::Metadata) -> Self {
            Self {
                len: metadata.len(),
                modified: metadata.modified().ok().map(|time| time.into_std()),
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                nlink: metadata.nlink(),
            }
        }
    }

    impl From<&std::fs::Metadata> for Stat {
        fn from(metadata: &std::fs::Metadata) -> Self {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: metadata.len(),
                modified: metadata.modified().ok(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                nlink: metadata.nlink(),
            }
        }
    }

    impl Inspect for cap_std::fs::File {
        fn stat(&self) -> io::Result<Stat> {
            Ok(Stat::from(&self.metadata()?))
        }
    }

    impl Inspect for std::fs::File {
        fn stat(&self) -> io::Result<Stat> {
            Ok(Stat::from(&self.metadata()?))
        }
    }

    impl Inspect for Dir {
        fn stat(&self) -> io::Result<Stat> {
            Ok(Stat::from(&self.dir_metadata()?))
        }
    }

    impl InspectAt for Dir {
        fn stat_at<P: AsRef<Path>>(&self, name: P) -> io::Result<Stat> {
            Ok(Stat::from(&self.symlink_metadata(name)?))
        }
    }

    pub(in crate::runtime) fn stat_path(path: &Path) -> io::Result<Stat> {
        Ok(Stat::from(&std::fs::symlink_metadata(path)?))
    }

    impl PrivateOpen for cap_std::fs::OpenOptions {
        fn no_follow(&mut self) -> &mut Self {
            self.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        }

        fn directory(&mut self) -> &mut Self {
            self.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        }

        fn owner_only(&mut self) -> &mut Self {
            self.mode(0o600)
        }
    }

    impl PrivateOpen for std::fs::OpenOptions {
        fn no_follow(&mut self) -> &mut Self {
            use std::os::unix::fs::OpenOptionsExt as _;
            self.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        }

        fn directory(&mut self) -> &mut Self {
            use std::os::unix::fs::OpenOptionsExt as _;
            self.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        }

        fn owner_only(&mut self) -> &mut Self {
            use std::os::unix::fs::OpenOptionsExt as _;
            self.mode(0o600)
        }
    }

    /// The owner every private object must have.
    pub(in crate::runtime) fn current_owner() -> u32 {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// Takes an exclusive advisory lock without waiting. The lock is shared
    /// with every descriptor duplicated or inherited from this one.
    pub(in crate::runtime) fn try_lock(file: &impl AsRawFd) -> bool {
        // SAFETY: the descriptor is open for the duration of the call.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    /// Create a `0700` directory below `parent`.
    pub(in crate::runtime) fn create_private_dir(parent: &Dir, name: &str) -> io::Result<()> {
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        parent.create_dir_with(name, &builder)
    }

    /// Persist the entries of `directory`.
    pub(in crate::runtime) fn sync_directory(directory: &Dir) -> io::Result<()> {
        directory.try_clone()?.into_std_file().sync_all()
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::runtime::editor::editor_storage::windows::{
        access, create_private_directory, information,
    };
    use cap_std::fs::OpenOptionsExt as _;
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
        GetFinalPathNameByHandleW, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        MoveFileExW, READ_CONTROL,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    const SYMBOLIC_LINK: u32 = 0o120_000;
    /// Seconds from 1601-01-01, the `FILETIME` epoch, to the Unix epoch.
    const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;

    /// The owner value of an object owned by this process's user.
    const OWNED: u32 = 0;

    fn stat_handle(handle: &impl AsRawHandle) -> io::Result<Stat> {
        let information = information(handle)?;
        let access = access(handle)?;
        let attributes = information.dwFileAttributes;
        let directory = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let kind = if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            SYMBOLIC_LINK
        } else if directory {
            DIRECTORY
        } else {
            REGULAR
        };
        let permissions = match (access.foreign_write, access.foreign_read, directory) {
            (true, _, true) => 0o777,
            (true, _, false) => 0o666,
            (false, true, true) => 0o755,
            (false, true, false) => 0o644,
            (false, false, true) => 0o700,
            (false, false, false) => 0o600,
        };
        let written = information.ftLastWriteTime;
        let ticks = (u64::from(written.dwHighDateTime) << 32) | u64::from(written.dwLowDateTime);
        let modified = SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(FILETIME_UNIX_OFFSET))
            .and_then(|epoch| {
                epoch.checked_add(Duration::new(
                    ticks / 10_000_000,
                    (ticks % 10_000_000) as u32 * 100,
                ))
            });
        Ok(Stat {
            len: (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow),
            modified,
            dev: u64::from(information.dwVolumeSerialNumber),
            ino: (u64::from(information.nFileIndexHigh) << 32)
                | u64::from(information.nFileIndexLow),
            mode: kind | permissions,
            uid: if access.owned { OWNED } else { u32::MAX },
            nlink: u64::from(information.nNumberOfLinks),
        })
    }

    impl Inspect for cap_std::fs::File {
        fn stat(&self) -> io::Result<Stat> {
            stat_handle(self)
        }
    }

    impl Inspect for std::fs::File {
        fn stat(&self) -> io::Result<Stat> {
            stat_handle(self)
        }
    }

    impl Inspect for Dir {
        fn stat(&self) -> io::Result<Stat> {
            stat_handle(&self.as_handle())
        }
    }

    /// Enough access to read attributes and the security descriptor of an
    /// entry itself, without following it.
    fn entry_options() -> cap_std::fs::OpenOptions {
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        options
    }

    impl InspectAt for Dir {
        fn stat_at<P: AsRef<Path>>(&self, name: P) -> io::Result<Stat> {
            self.open_with(name, &entry_options())?.stat()
        }
    }

    pub(in crate::runtime) fn stat_path(path: &Path) -> io::Result<Stat> {
        use std::os::windows::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .stat()
    }

    impl PrivateOpen for cap_std::fs::OpenOptions {
        fn no_follow(&mut self) -> &mut Self {
            self.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        }

        fn directory(&mut self) -> &mut Self {
            self.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        }

        fn owner_only(&mut self) -> &mut Self {
            self
        }
    }

    impl PrivateOpen for std::fs::OpenOptions {
        fn no_follow(&mut self) -> &mut Self {
            use std::os::windows::fs::OpenOptionsExt as _;
            self.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        }

        fn directory(&mut self) -> &mut Self {
            use std::os::windows::fs::OpenOptionsExt as _;
            self.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        }

        fn owner_only(&mut self) -> &mut Self {
            self
        }
    }

    pub(in crate::runtime) fn current_owner() -> u32 {
        OWNED
    }

    /// Takes an exclusive lock on the whole file without waiting. The lock
    /// belongs to this handle and ends when it closes.
    pub(in crate::runtime) fn try_lock(file: &impl AsRawHandle) -> bool {
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: the handle is open and synchronous, so the call completes
        // before `overlapped` goes out of scope.
        let locked = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if locked == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_LOCK_VIOLATION as i32) {
                tracing::debug!(%error, "lock private file failed");
            }
            return false;
        }
        true
    }

    /// The final path of an open directory, as `\\?\` form.
    pub(in crate::runtime) fn directory_path(directory: &Dir) -> io::Result<std::path::PathBuf> {
        let handle = directory.as_handle();
        let mut buffer = vec![0u16; 512];
        loop {
            // SAFETY: the buffer holds `len` UTF-16 units.
            let length = unsafe {
                GetFinalPathNameByHandleW(
                    handle.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    FILE_NAME_NORMALIZED,
                )
            } as usize;
            if length == 0 {
                return Err(io::Error::last_os_error());
            }
            if length < buffer.len() {
                buffer.truncate(length);
                return Ok(std::ffi::OsString::from_wide(&buffer).into());
            }
            buffer.resize(length + 1, 0);
        }
    }

    /// Rename `from` to `to` within `directory`, failing if `to` exists.
    pub(in crate::runtime) fn rename_no_replace(
        directory: &Dir,
        from: &str,
        to: &str,
    ) -> io::Result<()> {
        let base = directory_path(directory)?;
        let wide = |name: &str| {
            base.join(name)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
        };
        let (from, to) = (wide(from), wide(to));
        // SAFETY: both paths are terminated and live for the call.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Create a directory below `parent` with a protected owner-only DACL.
    pub(in crate::runtime) fn create_private_dir(parent: &Dir, name: &str) -> io::Result<()> {
        create_private_directory(&directory_path(parent)?.join(name))
    }

    /// NTFS journals directory changes; a directory handle cannot be flushed
    /// without write access, so this only confirms the handle is usable.
    pub(in crate::runtime) fn sync_directory(directory: &Dir) -> io::Result<()> {
        directory.stat().map(drop)
    }
}

pub(in crate::runtime) use platform::*;
