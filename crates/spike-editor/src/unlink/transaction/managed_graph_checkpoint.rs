//! Private graph checkpoints. Storage never publishes, commits or removes files.

use super::{
    CachedManagedProfileGraphPreparation, ManagedLinkedCacheReceipt,
    verify_cached_managed_profile_graph, verify_cached_managed_profile_graph_cache_handoff,
    verify_cached_managed_profile_graph_creation, verify_cached_managed_profile_graph_phase,
    verify_cached_managed_profile_graph_rollback,
};
use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
use anyhow::{Result, anyhow, ensure};
#[cfg(unix)]
use cap_std::fs::{Dir, OpenOptionsExt as _};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[cfg(unix)]
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::path::PathBuf;

const VERSION: u32 = 1;
const MAX_BYTES: u64 = 128 * 1024 * 1024;

#[doc(hidden)]
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedGraphCheckpointKind {
    Prepared,
    Creating,
    Publishing,
    Published,
    CacheCommit,
    Restoring,
}

/// Record a cleanup-only decision from the selected snapshot. Old input bindings
/// are not certified, and no cache receipt is granted by this operation.
#[doc(hidden)]
pub fn begin_managed_graph_checkpoint_rollback(
    path: &Path,
    kind: ManagedGraphCheckpointKind,
    restoring: &Path,
) -> Result<()> {
    let (version, plan, files) = match kind {
        ManagedGraphCheckpointKind::Prepared => {
            let record: PreparedRecord = read_record(path)?;
            (record.version, record.plan, Vec::new())
        }
        ManagedGraphCheckpointKind::Creating => {
            let record: ManagedGraphCreationCheckpoint = read_record(path)?;
            (record.version, record.plan, record.created)
        }
        ManagedGraphCheckpointKind::Publishing => {
            let record: ManagedGraphPublicationCheckpoint = read_record(path)?;
            (record.version, record.plan, record.files)
        }
        ManagedGraphCheckpointKind::Published => {
            let record: PublishedManagedGraphCheckpoint = read_record(path)?;
            (record.version, record.plan, record.files)
        }
        ManagedGraphCheckpointKind::CacheCommit => {
            let record: CacheCommitRecord = read_record(path)?;
            (record.version, record.plan, record.files)
        }
        ManagedGraphCheckpointKind::Restoring => {
            return Err(anyhow!("Rollback intent is already recorded"));
        }
    };
    ensure!(version == VERSION, "Checkpoint version is unsupported");
    super::managed_graph_copy::verify_rollback_files(&plan, &files)?;
    write_record(
        restoring,
        &RollbackRecordRef {
            version: VERSION,
            phase: RollbackPhase::Restoring,
            plan: &plan,
            files: &files,
            cache_receipt: None,
        },
    )
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RollbackPhase {
    Restoring,
}

#[derive(Serialize)]
struct RollbackRecordRef<'a> {
    version: u32,
    phase: RollbackPhase,
    plan: &'a CachedManagedProfileGraphPreparation,
    files: &'a [PublishedProfileSource],
    cache_receipt: Option<&'a ManagedLinkedCacheReceipt>,
}

#[doc(hidden)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedGraphRollbackCheckpoint {
    version: u32,
    phase: RollbackPhase,
    plan: CachedManagedProfileGraphPreparation,
    files: Vec<PublishedProfileSource>,
    cache_receipt: Option<ManagedLinkedCacheReceipt>,
}

impl ManagedGraphRollbackCheckpoint {
    pub fn into_parts(
        self,
    ) -> (
        CachedManagedProfileGraphPreparation,
        Vec<PublishedProfileSource>,
        Option<ManagedLinkedCacheReceipt>,
    ) {
        (self.plan, self.files, self.cache_receipt)
    }
}

/// Persist rollback intent without deleting files or rewinding a committed cache.
#[doc(hidden)]
pub async fn save_managed_graph_rollback_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    files: &[PublishedProfileSource],
    cache_receipt: Option<&ManagedLinkedCacheReceipt>,
) -> Result<()> {
    super::managed_graph_copy::verify_rollback_files(plan, files)?;
    write_record(
        path,
        &RollbackRecordRef {
            version: VERSION,
            phase: RollbackPhase::Restoring,
            plan,
            files,
            cache_receipt,
        },
    )
}

/// Revalidate remaining recorded files and bound inputs after partial removal.
#[doc(hidden)]
pub async fn load_managed_graph_rollback_checkpoint(
    path: &Path,
) -> Result<ManagedGraphRollbackCheckpoint> {
    let record: ManagedGraphRollbackCheckpoint = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    let RollbackPhase::Restoring = record.phase;
    verify_cached_managed_profile_graph_rollback(
        &record.plan,
        &record.files,
        record.cache_receipt.as_ref(),
    )
    .await?;
    Ok(record)
}

/// Import a recorded cleanup intent without asserting that its old inputs are still current.
#[doc(hidden)]
pub fn load_managed_graph_rollback_cleanup_checkpoint(
    path: &Path,
) -> Result<ManagedGraphRollbackCheckpoint> {
    let record: ManagedGraphRollbackCheckpoint = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    let RollbackPhase::Restoring = record.phase;
    super::managed_graph_copy::verify_rollback_files(&record.plan, &record.files)?;
    Ok(record)
}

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

#[derive(Serialize)]
struct CreationRecordRef<'a> {
    version: u32,
    plan: &'a CachedManagedProfileGraphPreparation,
    created: &'a [PublishedProfileSource],
}

#[doc(hidden)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedGraphCreationCheckpoint {
    version: u32,
    plan: CachedManagedProfileGraphPreparation,
    created: Vec<PublishedProfileSource>,
}

impl ManagedGraphCreationCheckpoint {
    pub fn into_parts(
        self,
    ) -> (
        CachedManagedProfileGraphPreparation,
        Vec<PublishedProfileSource>,
    ) {
        (self.plan, self.created)
    }
}

/// Persist a verified creation subset without publishing cache state or
/// overwriting the previous step. The caller supplies a new record path.
#[doc(hidden)]
pub async fn save_managed_graph_creation_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    created: &[PublishedProfileSource],
) -> Result<()> {
    verify_cached_managed_profile_graph_creation(plan, created).await?;
    write_record(
        path,
        &CreationRecordRef {
            version: VERSION,
            plan,
            created,
        },
    )
}

#[doc(hidden)]
pub async fn load_managed_graph_creation_checkpoint(
    path: &Path,
) -> Result<ManagedGraphCreationCheckpoint> {
    let record: ManagedGraphCreationCheckpoint = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    verify_cached_managed_profile_graph_creation(&record.plan, &record.created).await?;
    Ok(record)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PublicationPhase {
    Publishing,
}

#[derive(Serialize)]
struct PublicationRecordRef<'a> {
    version: u32,
    phase: PublicationPhase,
    plan: &'a CachedManagedProfileGraphPreparation,
    files: &'a [PublishedProfileSource],
}

#[doc(hidden)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedGraphPublicationCheckpoint {
    version: u32,
    phase: PublicationPhase,
    plan: CachedManagedProfileGraphPreparation,
    files: Vec<PublishedProfileSource>,
}

impl ManagedGraphPublicationCheckpoint {
    pub fn into_parts(
        self,
    ) -> (
        CachedManagedProfileGraphPreparation,
        Vec<PublishedProfileSource>,
    ) {
        (self.plan, self.files)
    }
}

/// Record native staged-file identities before linking them to planned destinations.
/// Missing recorded destinations are permitted; existing ones must match exactly.
#[doc(hidden)]
pub async fn save_managed_graph_publication_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    files: &[PublishedProfileSource],
) -> Result<()> {
    verify_cached_managed_profile_graph_rollback(plan, files, None).await?;
    write_record(
        path,
        &PublicationRecordRef {
            version: VERSION,
            phase: PublicationPhase::Publishing,
            plan,
            files,
        },
    )
}

#[doc(hidden)]
pub async fn load_managed_graph_publication_checkpoint(
    path: &Path,
) -> Result<ManagedGraphPublicationCheckpoint> {
    let record: ManagedGraphPublicationCheckpoint = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    let PublicationPhase::Publishing = record.phase;
    verify_cached_managed_profile_graph_rollback(&record.plan, &record.files, None).await?;
    Ok(record)
}

#[derive(Serialize)]
struct PublishedRecordRef<'a> {
    version: u32,
    plan: &'a CachedManagedProfileGraphPreparation,
    files: &'a [PublishedProfileSource],
    cache_receipt: Option<&'a ManagedLinkedCacheReceipt>,
}

/// A revalidated publication record, not a runtime activation or cleanup decision.
#[doc(hidden)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedManagedGraphCheckpoint {
    version: u32,
    plan: CachedManagedProfileGraphPreparation,
    files: Vec<PublishedProfileSource>,
    cache_receipt: Option<ManagedLinkedCacheReceipt>,
}

impl PublishedManagedGraphCheckpoint {
    pub fn into_parts(
        self,
    ) -> (
        CachedManagedProfileGraphPreparation,
        Vec<PublishedProfileSource>,
        Option<ManagedLinkedCacheReceipt>,
    ) {
        (self.plan, self.files, self.cache_receipt)
    }

    pub fn plan(&self) -> &CachedManagedProfileGraphPreparation {
        &self.plan
    }

    pub fn files(&self) -> &[PublishedProfileSource] {
        &self.files
    }

    pub fn cache_receipt(&self) -> Option<&ManagedLinkedCacheReceipt> {
        self.cache_receipt.as_ref()
    }
}

#[derive(Serialize)]
struct CacheCommitRecordRef<'a> {
    version: u32,
    plan: &'a CachedManagedProfileGraphPreparation,
    files: &'a [PublishedProfileSource],
    expected_cache_generation: &'a Path,
    expected_receipt: &'a ManagedLinkedCacheReceipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheCommitRecord {
    version: u32,
    plan: CachedManagedProfileGraphPreparation,
    files: Vec<PublishedProfileSource>,
    expected_cache_generation: PathBuf,
    expected_receipt: ManagedLinkedCacheReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedGraphCacheCommitOutcome {
    Pending,
    Committed,
}

/// The observed cache outcome, not a request to resume or undo the transaction.
#[doc(hidden)]
pub struct ManagedGraphCacheCommitCheckpoint {
    record: CacheCommitRecord,
    outcome: ManagedGraphCacheCommitOutcome,
}

impl ManagedGraphCacheCommitCheckpoint {
    pub fn into_parts(
        self,
    ) -> (
        CachedManagedProfileGraphPreparation,
        Vec<PublishedProfileSource>,
        Option<ManagedLinkedCacheReceipt>,
        ManagedGraphCacheCommitOutcome,
    ) {
        let receipt = (self.outcome == ManagedGraphCacheCommitOutcome::Committed)
            .then_some(self.record.expected_receipt);
        (self.record.plan, self.record.files, receipt, self.outcome)
    }

    pub fn plan(&self) -> &CachedManagedProfileGraphPreparation {
        &self.record.plan
    }

    pub fn files(&self) -> &[PublishedProfileSource] {
        &self.record.files
    }

    pub fn outcome(&self) -> ManagedGraphCacheCommitOutcome {
        self.outcome
    }

    pub fn committed_receipt(&self) -> Option<&ManagedLinkedCacheReceipt> {
        (self.outcome == ManagedGraphCacheCommitOutcome::Committed)
            .then_some(&self.record.expected_receipt)
    }
}

// Called only after the cache writer has verified its private successor and
// complete file publication, while it still holds the writer lease.
pub(super) fn write_cache_commit_intent(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    files: &[PublishedProfileSource],
    expected_cache_generation: &Path,
    expected_receipt: &ManagedLinkedCacheReceipt,
) -> Result<()> {
    write_record(
        path,
        &CacheCommitRecordRef {
            version: VERSION,
            plan,
            files,
            expected_cache_generation,
            expected_receipt,
        },
    )
}

/// Resolve only the two recorded generations, then revalidate files and cache
/// bindings. An unrelated generation is an error, never an inferred outcome.
#[doc(hidden)]
pub async fn load_managed_graph_cache_commit_checkpoint(
    path: &Path,
) -> Result<ManagedGraphCacheCommitCheckpoint> {
    use crate::runtime::provider::cache_generation::CacheRead;
    let record: CacheCommitRecord = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    let reader = CacheRead::open(record.plan.cache_directory()).await?;
    let outcome = if reader.root == record.expected_cache_generation {
        verify_cached_managed_profile_graph_cache_handoff(
            &record.plan,
            &record.expected_receipt,
            ProfileSourceEditPhase::Published(&record.files),
        )
        .await?;
        ManagedGraphCacheCommitOutcome::Committed
    } else {
        ensure!(
            record.expected_receipt.cache_changed()
                && reader.root == record.plan.original_cache_generation(),
            "Checkpoint cache generation does not match the commit intent"
        );
        verify_cached_managed_profile_graph_phase(
            &record.plan,
            ProfileSourceEditPhase::Published(&record.files),
        )
        .await?;
        ManagedGraphCacheCommitOutcome::Pending
    };
    ensure!(
        CacheRead::open(record.plan.cache_directory()).await?.root == reader.root,
        "Cache generation changed during checkpoint verification"
    );
    Ok(ManagedGraphCacheCommitCheckpoint { record, outcome })
}

async fn verify_publication(
    plan: &CachedManagedProfileGraphPreparation,
    files: &[PublishedProfileSource],
    cache_receipt: Option<&ManagedLinkedCacheReceipt>,
) -> Result<()> {
    let phase = ProfileSourceEditPhase::Published(files);
    match cache_receipt {
        Some(receipt) => {
            verify_cached_managed_profile_graph_cache_handoff(plan, receipt, phase).await
        }
        None => verify_cached_managed_profile_graph_phase(plan, phase).await,
    }
}

/// Write a new publication checkpoint after verifying exact file identities and
/// either pre-commit cache state or the supplied successful cache handoff.
/// Use a separate path from the Prepared record; neither record is overwritten.
#[doc(hidden)]
pub async fn save_published_managed_graph_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
    files: &[PublishedProfileSource],
    cache_receipt: Option<&ManagedLinkedCacheReceipt>,
) -> Result<()> {
    verify_publication(plan, files, cache_receipt).await?;
    write_record(
        path,
        &PublishedRecordRef {
            version: VERSION,
            plan,
            files,
            cache_receipt,
        },
    )
}

/// Read and revalidate a publication record without inferring an unrecorded
/// cache commit, importing FFI handles, adopting files or running rollback.
#[doc(hidden)]
pub async fn load_published_managed_graph_checkpoint(
    path: &Path,
) -> Result<PublishedManagedGraphCheckpoint> {
    let record: PublishedManagedGraphCheckpoint = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    verify_publication(&record.plan, &record.files, record.cache_receipt.as_ref()).await?;
    Ok(record)
}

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

/// Persist a verified Original-stage plan without overwriting any checkpoint.
/// The caller provides an existing private directory. A record is published only
/// after its complete body is synced; this call does not publish configuration files.
#[doc(hidden)]
pub async fn save_prepared_managed_graph_checkpoint(
    path: &Path,
    plan: &CachedManagedProfileGraphPreparation,
) -> Result<()> {
    verify_cached_managed_profile_graph(plan).await?;
    write_record(
        path,
        &PreparedRecordRef {
            version: VERSION,
            plan,
        },
    )
}

#[cfg(unix)]
fn write_record(path: &Path, record: &impl Serialize) -> Result<()> {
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
        pub(super) path: PathBuf,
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
fn write_record(path: &Path, record: &impl Serialize) -> Result<()> {
    let directory = windows_storage::PrivateDirectory::open(path)?;
    let bytes = serde_json::to_vec(record)?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "Checkpoint exceeds the size limit"
    );
    ensure!(path.file_name().is_some(), "Checkpoint name is missing");
    let temporary = directory
        .path
        .join(format!(".checkpoint-{:032x}.tmp", rand::random::<u128>()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| anyhow!("Checkpoint cannot be created"))?;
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
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T> {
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

/// Load a private versioned record and revalidate the complete Original phase.
/// This does not import a FFI handle, adopt published files or execute cleanup.
#[doc(hidden)]
pub async fn load_prepared_managed_graph_checkpoint(
    path: &Path,
) -> Result<CachedManagedProfileGraphPreparation> {
    let record: PreparedRecord = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    verify_cached_managed_profile_graph(&record.plan).await?;
    Ok(record.plan)
}

#[cfg(unix)]
fn read_record<T: DeserializeOwned>(path: &Path) -> Result<T> {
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
