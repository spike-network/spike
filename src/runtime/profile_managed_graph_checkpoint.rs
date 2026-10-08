//! Private prepared-plan storage. No file publication, cache commit or recovery authority.

use super::{CachedManagedProfileGraphPreparation, verify_cached_managed_profile_graph};
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::{Dir, OpenOptionsExt as _};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const VERSION: u32 = 1;
const MAX_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Serialize)]
struct PreparedRecordRef<'a> {
    version: u32,
    plan: &'a CachedManagedProfileGraphPreparation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedRecord {
    version: u32,
    plan: CachedManagedProfileGraphPreparation,
}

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

/// Persist a verified Original-stage plan without overwriting any checkpoint.
/// The caller provides an existing private directory. Failed writes may leave
/// an incomplete record; no configuration files have been authorized by this call.
#[doc(hidden)]
pub async fn save_prepared_managed_graph_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<()> {
    verify_cached_managed_profile_graph(plan).await?;
    let directory = private_directory(path)?;
    let bytes = serde_json::to_vec(&PreparedRecordRef {
        version: VERSION,
        plan,
    })?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("Checkpoint name is missing"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = directory
        .open_with(Path::new(name), &options)
        .map_err(|_| anyhow!("Checkpoint cannot be created"))?
        .into_std();
    file.write_all(&bytes)
        .map_err(|_| anyhow!("Checkpoint write failed"))?;
    file.sync_all()
        .map_err(|_| anyhow!("Checkpoint file sync failed"))?;
    directory
        .try_clone()?
        .into_std_file()
        .sync_all()
        .map_err(|_| anyhow!("Checkpoint directory sync failed"))?;
    Ok(())
}

/// Load a private versioned record and revalidate the complete Original phase.
/// This does not import a FFI handle, adopt published files or execute cleanup.
#[doc(hidden)]
pub async fn load_prepared_managed_graph_checkpoint(
    path: &Path,
) -> Result<CachedManagedProfileGraphPreparation> {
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
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("Checkpoint read failed"))?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    let record: PreparedRecord =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("Checkpoint format is invalid"))?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    verify_cached_managed_profile_graph(&record.plan).await?;
    Ok(record.plan)
}
