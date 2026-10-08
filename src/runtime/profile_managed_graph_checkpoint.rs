//! Private graph checkpoints. Storage never publishes, commits or removes files.

use super::super::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
use super::{
    CachedManagedProfileGraphPreparation, ManagedLinkedCacheReceipt,
    verify_cached_managed_profile_graph, verify_cached_managed_profile_graph_cache_handoff,
    verify_cached_managed_profile_graph_creation, verify_cached_managed_profile_graph_phase,
    verify_cached_managed_profile_graph_rollback,
};
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::{Dir, OpenOptionsExt as _};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::path::PathBuf;

const VERSION: u32 = 1;
const MAX_BYTES: u64 = 128 * 1024 * 1024;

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
    write_record(
        path,
        &PreparedRecordRef {
            version: VERSION,
            plan,
        },
    )
}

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
    let record: PreparedRecord = read_record(path)?;
    ensure!(
        record.version == VERSION,
        "Checkpoint version is unsupported"
    );
    verify_cached_managed_profile_graph(&record.plan).await?;
    Ok(record.plan)
}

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
