//! Private checkpoint records. A record is written once into a private
//! directory, published only after its body is synced, and never replaced.

use anyhow::{Result, anyhow, ensure};
#[cfg(unix)]
use cap_std::fs::{Dir, OpenOptionsExt as _};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) const VERSION: u32 = 1;
const MAX_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(unix)]
fn private_directory(path: &Path) -> Result<Dir> {
    ensure!(path.is_absolute(), "Checkpoint path must be absolute");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Checkpoint directory is missing"))?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| anyhow!("Checkpoint directory is unavailable"))?;
    let metadata = directory.metadata()?;
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
        "Checkpoint directory must be private"
    );
    Ok(Dir::from_std_file(directory))
}

#[cfg(unix)]
pub(super) fn write_record(path: &Path, record: &impl Serialize) -> Result<()> {
    let directory = private_directory(path)?;
    let bytes = serde_json::to_vec(record)?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("Checkpoint name is missing"))?;
    let name = CString::new(name.as_bytes()).map_err(|_| anyhow!("Checkpoint name is invalid"))?;
    let temporary = format!(".checkpoint-{:032x}.tmp", rand::random::<u128>());
    let temporary_name = CString::new(temporary.as_bytes())?;
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = directory
        .open_with(Path::new(&temporary), &options)
        .map_err(|_| anyhow!("Checkpoint cannot be created"))?
        .into_std();
    let result = (|| {
        #[cfg(test)]
        checkpoint_write_boundary(path, "partial", &mut file, &bytes);
        file.write_all(&bytes)
            .map_err(|_| anyhow!("Checkpoint write failed"))?;
        file.sync_all()
            .map_err(|_| anyhow!("Checkpoint file sync failed"))?;
        #[cfg(test)]
        checkpoint_write_boundary(path, "synced", &mut file, &bytes);
        let published = unsafe {
            libc::linkat(
                directory.as_raw_fd(),
                temporary_name.as_ptr(),
                directory.as_raw_fd(),
                name.as_ptr(),
                0,
            )
        };
        ensure!(published == 0, "Checkpoint cannot be published");
        directory
            .try_clone()?
            .into_std_file()
            .sync_all()
            .map_err(|_| anyhow!("Checkpoint directory sync failed"))?;
        #[cfg(test)]
        checkpoint_write_boundary(path, "published", &mut file, &bytes);
        Ok(())
    })();
    // The final record is already durable; leftover scratch files do not revoke it.
    if directory.remove_file(&temporary).is_ok() {
        let _ = directory
            .try_clone()
            .and_then(|dir| dir.into_std_file().sync_all());
    }
    result
}

/// Windows storage keeps the Unix contract with handle checks: the parent is a
/// plain private directory, records are never replaced, and a record is linked
/// into place only after its body is flushed. NTFS journals the link itself;
/// there is no separate directory sync.
#[cfg(windows)]
mod windows_storage {
    use anyhow::{Result, anyhow, ensure};
    use spike_fs::windows::{is_private, open_directory, same_directory};
    use std::fs::File;
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    pub(super) struct PrivateDirectory {
        path: PathBuf,
        handle: File,
    }

    impl PrivateDirectory {
        pub(super) fn open(path: &Path) -> Result<Self> {
            ensure!(path.is_absolute(), "Checkpoint path must be absolute");
            let parent = path
                .parent()
                .ok_or_else(|| anyhow!("Checkpoint directory is missing"))?;
            let handle = open_directory(parent)
                .map_err(|_| anyhow!("Checkpoint directory is unavailable"))?;
            ensure!(
                is_private(&handle).unwrap_or(false),
                "Checkpoint directory must be private"
            );
            Ok(Self {
                path: parent.to_path_buf(),
                handle,
            })
        }

        pub(super) fn create_temporary(&self) -> Result<(PathBuf, File)> {
            let path = self
                .path
                .join(format!(".checkpoint-{:032x}.tmp", rand::random::<u128>()));
            let file = File::options()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|_| anyhow!("Checkpoint cannot be created"))?;
            Ok((path, file))
        }

        /// Path operations stay inside the verified directory only while its
        /// name still resolves to the held handle.
        pub(super) fn verify(&self) -> Result<()> {
            let current =
                open_directory(&self.path).map_err(|_| anyhow!("Checkpoint directory changed"))?;
            ensure!(
                same_directory(&self.handle, &current).unwrap_or(false),
                "Checkpoint directory changed"
            );
            Ok(())
        }
    }

    /// Open a regular private file itself, never the target of a reparse point.
    pub(super) fn open_record(directory: &PrivateDirectory, path: &Path) -> Result<File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| anyhow!("Checkpoint is unavailable"))?;
        directory.verify()?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && is_private(&file).unwrap_or(false),
            "Checkpoint file must be private"
        );
        Ok(file)
    }
}

#[cfg(windows)]
pub(super) fn write_record(path: &Path, record: &impl Serialize) -> Result<()> {
    let directory = windows_storage::PrivateDirectory::open(path)?;
    let bytes = serde_json::to_vec(record)?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    ensure!(path.file_name().is_some(), "Checkpoint name is missing");
    let (temporary, mut file) = directory.create_temporary()?;
    let result = (|| {
        #[cfg(test)]
        checkpoint_write_boundary(path, "partial", &mut file, &bytes);
        file.write_all(&bytes)
            .map_err(|_| anyhow!("Checkpoint write failed"))?;
        file.sync_all()
            .map_err(|_| anyhow!("Checkpoint file sync failed"))?;
        #[cfg(test)]
        checkpoint_write_boundary(path, "synced", &mut file, &bytes);
        directory.verify()?;
        // A hard link never replaces an existing record.
        std::fs::hard_link(&temporary, path)
            .map_err(|_| anyhow!("Checkpoint cannot be published"))?;
        directory.verify()?;
        #[cfg(test)]
        checkpoint_write_boundary(path, "published", &mut file, &bytes);
        Ok(())
    })();
    drop(file);
    // The final record is already durable; leftover scratch files do not revoke it.
    let _ = std::fs::remove_file(&temporary);
    result
}

#[cfg(windows)]
pub(super) fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let directory = windows_storage::PrivateDirectory::open(path)?;
    let file = windows_storage::open_record(&directory, path)?;
    read_bounded(file)
}

#[cfg(test)]
fn checkpoint_write_boundary(path: &Path, boundary: &str, file: &mut std::fs::File, bytes: &[u8]) {
    if std::env::var_os("SPIKE_TEST_CHECKPOINT_PATH").as_deref() != Some(path.as_os_str())
        || std::env::var("SPIKE_TEST_CHECKPOINT_BOUNDARY").as_deref() != Ok(boundary)
    {
        return;
    }
    if boundary == "partial" {
        file.write_all(&bytes[..bytes.len() / 2]).unwrap();
        file.sync_all().unwrap();
    }
    std::process::exit(73);
}

#[cfg(unix)]
pub(super) fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let directory = private_directory(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("Checkpoint name is missing"))?;
    let name = CString::new(name.as_bytes()).map_err(|_| anyhow!("Checkpoint name is invalid"))?;
    // cap-std resolves symlinks itself, so enforce no-follow at the OS boundary.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    ensure!(fd >= 0, "Checkpoint is unavailable");
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "Checkpoint file must be private"
    );
    read_bounded(file)
}

fn read_bounded<T: DeserializeOwned>(file: std::fs::File) -> Result<T> {
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("Checkpoint read failed"))?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("Checkpoint format is invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn record() -> serde_json::Value {
        json!({"version":1,"payload":"mock-snapshot".repeat(64)})
    }

    #[test]
    fn checkpoint_publication_survives_process_exit_without_partial_final_records() {
        for boundary in ["partial", "synced", "published"] {
            let root = std::env::temp_dir()
                .join(format!("spike-checkpoint-{:032x}", rand::random::<u128>()));
            #[cfg(unix)]
            {
                std::fs::create_dir(&root).unwrap();
                std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            #[cfg(windows)]
            spike_fs::windows::create_private_directory(&root).unwrap();
            let fixture = Fixture(root.canonicalize().unwrap());
            let old = fixture.0.join("previous.json");
            write_record(&old, &json!({"version":1,"previous":true})).unwrap();
            let path = fixture.0.join("next.json");
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    format!(
                        "{}::checkpoint_write_process_fixture",
                        module_path!().trim_start_matches("spike_editor::")
                    )
                    .as_str(),
                    "--ignored",
                ])
                .env("SPIKE_TEST_CHECKPOINT_PATH", &path)
                .env("SPIKE_TEST_CHECKPOINT_BOUNDARY", boundary)
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(73),
                "child did not reach {boundary}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            assert_eq!(
                read_record::<serde_json::Value>(&old).unwrap(),
                json!({"version":1,"previous":true})
            );
            assert_eq!(path.exists(), boundary == "published");
            if path.exists() {
                assert_eq!(read_record::<serde_json::Value>(&path).unwrap(), record());
            }
            let scratch: Vec<_> = std::fs::read_dir(&fixture.0)
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".checkpoint-")
                })
                .collect();
            assert_eq!(scratch.len(), 1);
            let staged = scratch[0].metadata().unwrap();
            #[cfg(unix)]
            assert_eq!(staged.permissions().mode() & 0o777, 0o600);
            if boundary == "partial" {
                assert!(staged.len() < serde_json::to_vec(&record()).unwrap().len() as u64);
            } else {
                assert_eq!(
                    read_record::<serde_json::Value>(&scratch[0].path()).unwrap(),
                    record()
                );
            }
            let before = std::fs::read(&old).unwrap();
            assert!(write_record(&old, &record()).is_err());
            assert_eq!(std::fs::read(&old).unwrap(), before);
            assert_eq!(
                std::fs::read_dir(&fixture.0).unwrap().count(),
                if path.exists() { 3 } else { 2 }
            );
        }
    }

    #[test]
    #[ignore = "subprocess fixture invoked by checkpoint publication test"]
    fn checkpoint_write_process_fixture() {
        let path = PathBuf::from(std::env::var_os("SPIKE_TEST_CHECKPOINT_PATH").unwrap());
        write_record(&path, &record()).unwrap();
        panic!("checkpoint boundary was not reached");
    }
}
