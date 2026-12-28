//! Publish snapshot resources together, never one downloaded file at a time.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use super::file_lease::FileLease;
use crate::runtime::directories::ensure_private_directory;

const CURRENT: &str = "remote-cache.json";
const GENERATIONS: &str = "remote-generations";
const LOCK: &str = "remote-cache.lock";
const LEASE: &str = "generation.lock";
const PREPARED: &str = "prepared-current.json";
const MAX_GENERATIONS: usize = 32;
const WRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_RETRY: Duration = Duration::from_millis(25);
const READ_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const NAMESPACES: &[&str] = &[
    "include",
    "policy-path",
    "ruleset",
    "map-local",
    "scripts",
    "managed-profile",
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    schema_version: u32,
    generation: String,
}

fn generation_name(name: &str) -> bool {
    let name = name.strip_prefix("g-").unwrap_or(name);
    name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn active_root(root: &Path) -> Result<PathBuf> {
    let path = root.join(CURRENT);
    let mut options = OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(root.to_path_buf()),
        Err(error) => return Err(error).context("open remote cache generation"),
    };
    if !file.metadata()?.is_file() {
        bail!("remote cache generation pointer is not a regular file");
    }
    let mut bytes = Vec::new();
    file.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        bail!("remote cache generation pointer exceeds size limit");
    }
    let current: Current =
        serde_json::from_slice(&bytes).context("parse remote cache generation")?;
    if current.schema_version != 1 || !generation_name(&current.generation) {
        bail!("invalid remote cache generation identity");
    }
    let generations = root.join(GENERATIONS);
    if !fs::symlink_metadata(&generations)?.file_type().is_dir() {
        bail!("remote cache generation container is not a directory");
    }
    let directory = generations.join(current.generation);
    if !fs::symlink_metadata(&directory)?.file_type().is_dir() {
        bail!("remote cache generation is not a directory");
    }
    Ok(directory)
}

pub(super) fn resolve_cache_dir(directory: &Path) -> Result<PathBuf> {
    let active = active_root(directory)?;
    if active != directory {
        return Ok(active);
    }
    // policy-path historically uses its own cache_dir instead of a namespace.
    if directory
        .file_name()
        .is_some_and(|name| name == "policy-path")
    {
        return Ok(
            active_root(directory.parent().context("policy cache has no parent")?)?
                .join("policy-path"),
        );
    }
    Ok(active)
}

/// A read-only build pins one generation while a writer may prepare a successor.
pub struct CacheRead {
    pub root: PathBuf,
    _lock: Option<FileLease>,
}

impl CacheRead {
    pub async fn open(root: &Path) -> Result<Self> {
        Self::open_until(root, tokio::time::Instant::now() + READ_LOCK_TIMEOUT).await
    }

    async fn open_until(root: &Path, deadline: tokio::time::Instant) -> Result<Self> {
        loop {
            let root = root.to_path_buf();
            let reader = tokio::task::spawn_blocking(move || {
                // Retry a retired generation reclaimed between pointer read and
                // lease acquisition. Writers do not lock the published generation.
                for _ in 0..3 {
                    let active = active_root(&root)?;
                    let path = if active == root {
                        root.join(LOCK)
                    } else {
                        active.join(LEASE)
                    };
                    let mut options = OpenOptions::new();
                    options.read(true);
                    no_follow(&mut options);
                    let lock = match options.open(path) {
                        Ok(file) => {
                            match file.try_lock_shared() {
                                Ok(()) => {}
                                Err(std::fs::TryLockError::WouldBlock) => continue,
                                Err(error) => {
                                    return Err(error).context("acquire remote cache read lease");
                                }
                            }
                            Some(FileLease::acquired(file))
                        }
                        Err(error)
                            if error.kind() == std::io::ErrorKind::NotFound && active == root =>
                        {
                            None
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error).context("open remote cache read lease"),
                    };
                    if active != root && !active.is_dir() {
                        continue;
                    }
                    return Ok(Some(Self {
                        root: active,
                        _lock: lock,
                    }));
                }
                Ok(None)
            })
            .await
            .context("read remote cache generation task")??;
            if let Some(reader) = reader {
                return Ok(reader);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                bail!("timed out acquiring a remote cache read lease");
            }
            // A legacy view shares the writer lock until its first migration.
            // Contention is not a source change; wait without occupying a worker.
            tokio::time::sleep(LOCK_RETRY.min(deadline - now)).await;
        }
    }
}

pub(crate) fn bounded_provider_refresh_item_error(detail: impl AsRef<str>) -> String {
    detail.as_ref().chars().take(512).collect()
}

#[derive(Debug, Clone)]
pub struct ProviderLoadOutcome {
    pub kind: String,
    pub source: String,
    pub error: Option<String>,
}

/// Candidate-owned results: cache hits do not clear errors, and successes are
/// published only with the snapshot that actually activates their contents.
#[derive(Debug, Default)]
pub struct ProviderLoadOutcomes {
    inner: Mutex<BTreeMap<(String, String), Option<String>>>,
}

impl ProviderLoadOutcomes {
    pub fn record(&self, kind: &str, source: &str, error: Option<String>) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(
            (kind.into(), source.into()),
            error.map(bounded_provider_refresh_item_error),
        );
    }

    pub(crate) fn fail_if_recorded(&self, kind: &str, source: &str, error: &str) {
        let mut outcomes = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(outcome) = outcomes.get_mut(&(kind.into(), source.into()))
            && outcome.is_none()
        {
            *outcome = Some(bounded_provider_refresh_item_error(error));
        }
    }

    // Draining prevents a network-context activation from replaying results of
    // its reused cache generation and clearing a more recent refresh error.
    pub fn take(&self) -> Vec<ProviderLoadOutcome> {
        std::mem::take(&mut *self.inner.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|((kind, source), error)| ProviderLoadOutcome {
                kind,
                source,
                error,
            })
            .collect()
    }
}

pub fn cache_file(cache_dir: &Path, namespace: &str, url: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    let hex = hex::encode(h.finalize());
    cache_dir.join(namespace).join(format!("{hex}.txt"))
}

pub fn write_cache_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("cache path has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("cache path has no valid file name")?;
    let temp_prefix = format!(".{name}.");
    let _ = crate::atomic_file::cleanup_stale_temps(parent, &temp_prefix, ".tmp");
    let temporary = parent.join(format!(
        "{temp_prefix}{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
            .with_context(|| format!("replace cache {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub struct CacheGeneration {
    root: PathBuf,
    source: PathBuf,
    directory: PathBuf,
    // Releasing the exclusive file lock also marks this generation committed.
    lock: Mutex<Option<FileLease>>,
    provider_loads: ProviderLoadOutcomes,
}

impl CacheGeneration {
    pub fn provider_loads(&self) -> &ProviderLoadOutcomes {
        &self.provider_loads
    }

    pub fn record_provider_load(&self, kind: &str, source: &str, error: Option<String>) {
        self.provider_loads.record(kind, source, error);
    }

    pub(crate) fn fail_provider_load_if_recorded(&self, kind: &str, source: &str, error: &str) {
        self.provider_loads.fail_if_recorded(kind, source, error);
    }

    pub fn take_provider_loads(&self) -> Vec<ProviderLoadOutcome> {
        self.provider_loads.take()
    }
    pub async fn begin(root: &Path) -> Result<Self> {
        let root = root.to_path_buf();
        let lock_root = root.clone();
        let lock = tokio::task::spawn_blocking(move || Self::open_write_lock(&lock_root))
            .await
            .context("open remote cache write lock task")??;
        Self::acquire_write_lock(&lock, WRITE_LOCK_TIMEOUT).await?;
        let lock = FileLease::acquired(lock);
        tokio::task::spawn_blocking(move || Self::begin_sync(root, lock))
            .await
            .context("stage remote cache generation task")?
    }

    fn open_write_lock(root: &Path) -> Result<File> {
        ensure_private_directory(root)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        no_follow(&mut options);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(root.join(LOCK))
            .context("open remote cache write lock")
    }

    async fn acquire_write_lock(lock: &File, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(()),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(error) => return Err(error).context("acquire remote cache write lock"),
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                bail!("timed out waiting for another remote cache build");
            }
            // Wait outside the blocking pool; cancellation drops the unopened
            // transaction without leaving a future writer queued behind the lock.
            tokio::time::sleep(LOCK_RETRY.min(deadline - now)).await;
        }
    }

    fn begin_sync(root: PathBuf, lock: FileLease) -> Result<Self> {
        let source = active_root(&root)?;
        let generations = root.join(GENERATIONS);
        ensure_private_directory(&generations)?;
        // The exclusive root lock serializes writers. Retired generations with
        // active reader leases survive until a later collection pass.
        for entry in fs::read_dir(&generations)? {
            let entry = entry?;
            if entry.path() != source
                && entry.file_name().to_str().is_some_and(generation_name)
                && entry.file_type()?.is_dir()
            {
                let mut options = OpenOptions::new();
                options.read(true).write(true);
                no_follow(&mut options);
                let lease = options.open(entry.path().join(LEASE));
                let reclaim = match &lease {
                    Ok(lease) => lease.try_lock().is_ok(),
                    Err(error) => {
                        error.kind() == std::io::ErrorKind::NotFound
                            && entry
                                .file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with("g-"))
                    }
                };
                if reclaim {
                    fs::remove_dir_all(entry.path())
                        .context("reclaim retired remote cache generation")?;
                }
            }
        }
        let retained = fs::read_dir(&generations)?.try_fold(0_usize, |count, entry| {
            let entry = entry?;
            Ok::<_, std::io::Error>(
                count
                    + usize::from(
                        entry.file_type()?.is_dir()
                            && entry.file_name().to_str().is_some_and(generation_name),
                    ),
            )
        })?;
        if retained >= MAX_GENERATIONS {
            bail!(
                "remote cache generation limit reached; waiting for existing readers to release their views"
            );
        }
        let directory = generations.join(format!("g-{:032x}", rand::random::<u128>()));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&directory)
            .context("create remote cache generation")?;
        let candidate = Self {
            root,
            source: source.clone(),
            directory,
            lock: Mutex::new(Some(lock)),
            provider_loads: Default::default(),
        };
        ensure_private_directory(&candidate.directory)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(candidate.directory.join(LEASE))?.sync_all()?;
        for namespace in NAMESPACES {
            let from = source.join(namespace);
            let entries = match fs::read_dir(&from) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("read previous remote cache namespace"),
            };
            if !fs::symlink_metadata(&from)?.file_type().is_dir() {
                bail!("remote cache namespace is not a directory");
            }
            let to = candidate.directory.join(namespace);
            ensure_private_directory(&to)?;
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                // Do not copy temporary files or adopt arbitrary cache contents.
                let Some(hash) = name.strip_suffix(".txt") else {
                    continue;
                };
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    continue;
                }
                if !entry.file_type()?.is_file() {
                    bail!("remote cache entry is not a regular file");
                }
                // Downloads replace files by rename. Hard links keep unchanged
                // bodies and mtimes without copying large resources on each reload.
                // Android forbids apps to link and audits each attempt.
                if cfg!(target_os = "android")
                    || fs::hard_link(entry.path(), to.join(name)).is_err()
                {
                    copy_entry(&entry.path(), &to.join(name))
                        .context("copy previous remote cache entry")?;
                }
            }
        }
        Ok(candidate)
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn source_directory(&self) -> &Path {
        &self.source
    }

    pub fn verify_source(&self) -> Result<()> {
        if active_root(&self.root)? != self.source {
            bail!("remote cache source generation changed during preparation");
        }
        Ok(())
    }

    pub fn prepare_commit(&self) -> Result<()> {
        let lock = self.lock.lock().unwrap_or_else(|error| error.into_inner());
        if lock.is_none() {
            return Ok(());
        }
        // File bodies were synced before rename. Persist their directory entries
        // before making the generation reachable from the single current pointer.
        for namespace in NAMESPACES {
            let directory = self.directory.join(namespace);
            if directory.exists() {
                sync_directory(&directory)?;
            }
        }
        let current = Current {
            schema_version: 1,
            generation: self
                .directory
                .file_name()
                .and_then(|name| name.to_str())
                .context("generation has no name")?
                .to_string(),
        };
        write_cache_atomic(
            &self.directory.join(PREPARED),
            &serde_json::to_vec(&current)?,
        )?;
        sync_directory(&self.directory)?;
        sync_directory(
            self.directory
                .parent()
                .context("generation has no parent")?,
        )?;
        Ok(())
    }

    /// Keep this rename and the runtime swap in the same non-yielding section.
    pub fn commit(&self) -> Result<()> {
        let mut lock = self.lock.lock().unwrap_or_else(|error| error.into_inner());
        if lock.is_none() {
            return Ok(());
        }
        fs::rename(self.directory.join(PREPARED), self.root.join(CURRENT))
            .context("publish remote cache generation")?;
        // Rename is the commit point. A post-rename sync error cannot turn this
        // into an abort that deletes the now-published directory.
        if let Err(error) = sync_directory(&self.root) {
            tracing::warn!(%error, "remote cache published but directory durability is unconfirmed");
        }
        lock.take();
        Ok(())
    }
}

impl Drop for CacheGeneration {
    fn drop(&mut self) {
        if self
            .lock
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
            && let Err(error) = fs::remove_dir_all(&self.directory)
        {
            tracing::warn!(%error, "failed to discard staged remote cache generation");
        }
    }
}

fn no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    // Open a reparse point itself; it never reports as a regular file.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = options;
}

fn copy_entry(source: &Path, target: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let mut source = options.open(source)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut target = options.open(target)?;
    std::io::copy(&mut source, &mut target)?;
    target.set_modified(source.metadata()?.modified()?)?;
    target.sync_all()?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?
        .sync_all()
        .context("sync remote cache directory")?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-cache-generation-{:032x}",
                rand::random::<u128>()
            ));
            ensure_private_directory(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn resource(root: &Path, namespace: &str) -> PathBuf {
        cache_file(root, namespace, "https://provider.example.test/resource")
    }

    fn write(root: &Path, namespace: &str, body: &[u8]) {
        ensure_private_directory(&root.join(namespace)).unwrap();
        write_cache_atomic(&resource(root, namespace), body).unwrap();
    }

    fn publish(generation: &CacheGeneration) {
        generation.prepare_commit().unwrap();
        generation.commit().unwrap();
    }

    #[test]
    fn copying_cache_entries_preserves_bytes_and_freshness_without_hard_links() {
        let fixture = Fixture::new();
        let source = fixture.0.join("source.txt");
        let target = fixture.0.join("target.txt");
        fs::write(&source, b"cached data").unwrap();
        File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(100))
            .unwrap();
        copy_entry(&source, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"cached data");
        assert_eq!(
            fs::metadata(&target).unwrap().modified().unwrap(),
            fs::metadata(&source).unwrap().modified().unwrap()
        );
        write_cache_atomic(&target, b"replacement").unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"cached data");
        assert!(
            copy_entry(&source, &target).is_err(),
            "copy must not overwrite existing targets"
        );
    }

    #[tokio::test]
    async fn cold_read_only_views_do_not_require_or_create_a_cache_directory() {
        let fixture = Fixture::new();
        let missing = fixture.0.join("missing-cache");
        let reader = CacheRead::open(&missing).await.unwrap();
        assert_eq!(reader.root, missing);
        assert!(!missing.exists());
    }

    #[tokio::test]
    async fn legacy_readers_wait_for_abandoned_or_published_migrations() {
        for commit in [false, true] {
            let fixture = Fixture::new();
            write(&fixture.0, "ruleset", b"old rules");
            let generation = CacheGeneration::begin(&fixture.0).await.unwrap();
            write(generation.directory(), "ruleset", b"new rules");
            let root = fixture.0.clone();
            let mut reader = tokio::spawn(async move { CacheRead::open(&root).await });
            assert!(
                tokio::time::timeout(Duration::from_millis(75), &mut reader)
                    .await
                    .is_err(),
                "a pending migration must not invalidate or admit a legacy reader"
            );
            let expected = if commit {
                publish(&generation);
                generation.directory().to_path_buf()
            } else {
                fixture.0.clone()
            };
            drop(generation);
            let view = tokio::time::timeout(Duration::from_secs(1), reader)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(view.root, expected);
            assert_eq!(
                fs::read(resource(&view.root, "ruleset")).unwrap(),
                if commit { b"new rules" } else { b"old rules" }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn legacy_read_wait_is_bounded_and_cancellation_does_not_retain_a_lease() {
        let fixture = Fixture::new();
        let generation = CacheGeneration::begin(&fixture.0).await.unwrap();
        let error = CacheRead::open_until(
            &fixture.0,
            tokio::time::Instant::now() + Duration::from_millis(75),
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("timed out acquiring"));
        let root = fixture.0.clone();
        let mut reader = tokio::spawn(async move { CacheRead::open(&root).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(75), &mut reader)
                .await
                .is_err()
        );
        reader.abort();
        assert!(reader.await.err().unwrap().is_cancelled());
        drop(generation);
        let next = tokio::time::timeout(Duration::from_secs(1), CacheGeneration::begin(&fixture.0))
            .await
            .unwrap()
            .unwrap();
        drop(next);
        assert_eq!(CacheRead::open(&fixture.0).await.unwrap().root, fixture.0);
    }

    #[tokio::test]
    async fn explicit_cache_roots_named_policy_path_are_not_treated_as_namespaces() {
        let fixture = Fixture::new();
        let root = fixture.0.join("policy-path");
        let generation = CacheGeneration::begin(&root).await.unwrap();
        write(generation.directory(), "ruleset", b"rules");
        publish(&generation);
        assert_eq!(resolve_cache_dir(&root).unwrap(), generation.directory());
        assert_eq!(
            resolve_cache_dir(&root.join("policy-path")).unwrap(),
            generation.directory().join("policy-path")
        );
    }

    #[tokio::test]
    async fn staged_resources_publish_together_or_leave_the_previous_generation() {
        let fixture = Fixture::new();
        write(&fixture.0, "policy-path", b"old policies");
        write(&fixture.0, "ruleset", b"old rules");
        let initial = CacheGeneration::begin(&fixture.0).await.unwrap();
        publish(&initial);
        let before = active_root(&fixture.0).unwrap();
        let candidate = CacheGeneration::begin(&fixture.0).await.unwrap();
        write(candidate.directory(), "policy-path", b"new policies");
        write(candidate.directory(), "ruleset", b"invalid rules");
        candidate.prepare_commit().unwrap();
        assert_eq!(active_root(&fixture.0).unwrap(), before);
        assert_eq!(
            fs::read(resource(&before, "policy-path")).unwrap(),
            b"old policies"
        );
        let abandoned = candidate.directory().to_path_buf();
        drop(candidate);
        assert!(!abandoned.exists());
        assert_eq!(active_root(&fixture.0).unwrap(), before);

        let candidate = CacheGeneration::begin(&fixture.0).await.unwrap();
        assert!(
            candidate.commit().is_err(),
            "unprepared activation must fail"
        );
        assert_eq!(active_root(&fixture.0).unwrap(), before);
        write(candidate.directory(), "policy-path", b"new policies");
        write(candidate.directory(), "ruleset", b"new rules");
        publish(&candidate);
        let after = active_root(&fixture.0).unwrap();
        assert_ne!(after, before);
        assert_eq!(
            fs::read(resource(&after, "policy-path")).unwrap(),
            b"new policies"
        );
        assert_eq!(fs::read(resource(&after, "ruleset")).unwrap(), b"new rules");
        assert_eq!(
            fs::read(resource(&before, "ruleset")).unwrap(),
            b"old rules"
        );
    }

    #[tokio::test]
    async fn writers_serialize_and_read_leases_survive_publication_and_collection() {
        let fixture = Fixture::new();
        let initial = CacheGeneration::begin(&fixture.0).await.unwrap();
        write(initial.directory(), "ruleset", b"first");
        publish(&initial);
        let reader = CacheRead::open(&fixture.0).await.unwrap();
        let old = reader.root.clone();
        for _ in 0..4 {
            let next = CacheGeneration::begin(&fixture.0).await.unwrap();
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(60),
                    CacheGeneration::begin(&fixture.0),
                )
                .await
                .is_err()
            );
            // A writer downloading a candidate must not interrupt previews.
            let current_reader = CacheRead::open(&fixture.0).await.unwrap();
            assert_eq!(current_reader.root, active_root(&fixture.0).unwrap());
            write(next.directory(), "ruleset", b"later");
            publish(&next);
            assert_eq!(fs::read(resource(&old, "ruleset")).unwrap(), b"first");
        }
        drop(reader);
        let next = CacheGeneration::begin(&fixture.0).await.unwrap();
        assert!(!old.exists());
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            2
        );
        drop(next);
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            1
        );
    }

    #[tokio::test]
    async fn contending_writer_waits_for_publication_and_copies_the_committed_generation() {
        let fixture = Fixture::new();
        let first = CacheGeneration::begin(&fixture.0).await.unwrap();
        write(first.directory(), "ruleset", b"first");
        let waiting = CacheGeneration::begin(&fixture.0);
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut waiting)
                .await
                .is_err()
        );
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            1
        );
        publish(&first);
        let second = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read(resource(second.directory(), "ruleset")).unwrap(),
            b"first"
        );
        publish(&second);
    }

    #[tokio::test]
    async fn writer_lock_timeout_and_cancellation_leave_no_queued_transaction() {
        let fixture = Fixture::new();
        let first = CacheGeneration::begin(&fixture.0).await.unwrap();
        let other_lock = CacheGeneration::open_write_lock(&fixture.0).unwrap();
        let error = CacheGeneration::acquire_write_lock(&other_lock, Duration::from_millis(40))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(
            tokio::time::timeout(
                Duration::from_millis(40),
                CacheGeneration::begin(&fixture.0)
            )
            .await
            .is_err()
        );
        drop(first);
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            0
        );
        let next = CacheGeneration::begin(&fixture.0).await.unwrap();
        publish(&next);
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            1
        );
    }

    #[tokio::test]
    async fn pinned_generations_have_bounded_admission_and_recover_after_readers_exit() {
        let fixture = Fixture::new();
        let mut readers = Vec::new();
        for _ in 0..MAX_GENERATIONS {
            let generation = CacheGeneration::begin(&fixture.0).await.unwrap();
            publish(&generation);
            readers.push(CacheRead::open(&fixture.0).await.unwrap());
        }
        let current = active_root(&fixture.0).unwrap();
        assert!(CacheGeneration::begin(&fixture.0).await.is_err());
        assert_eq!(active_root(&fixture.0).unwrap(), current);
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            MAX_GENERATIONS
        );
        drop(readers);
        let candidate = CacheGeneration::begin(&fixture.0).await.unwrap();
        assert_eq!(active_root(&fixture.0).unwrap(), current);
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            2
        );
        drop(candidate);
    }

    #[tokio::test]
    async fn invalid_pointer_never_falls_back_to_legacy_entries() {
        let fixture = Fixture::new();
        write(&fixture.0, "ruleset", b"legacy");
        for bytes in [
            b"broken".as_slice(),
            br#"{"schema_version":1,"generation":"../escape"}"#,
            br#"{"schema_version":2,"generation":"00000000000000000000000000000000"}"#,
        ] {
            write_cache_atomic(&fixture.0.join(CURRENT), bytes).unwrap();
            assert!(active_root(&fixture.0).is_err());
            assert!(CacheGeneration::begin(&fixture.0).await.is_err());
            assert!(CacheRead::open(&fixture.0).await.is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_migration_rejects_symlinks_without_touching_their_targets() {
        let fixture = Fixture::new();
        let outside = fixture.0.join("keep.txt");
        fs::write(&outside, b"keep").unwrap();
        ensure_private_directory(&fixture.0.join("ruleset")).unwrap();
        std::os::unix::fs::symlink(&outside, resource(&fixture.0, "ruleset")).unwrap();
        assert!(CacheGeneration::begin(&fixture.0).await.is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        assert!(!fixture.0.join(CURRENT).exists());
        assert_eq!(
            fs::read_dir(fixture.0.join(GENERATIONS)).unwrap().count(),
            0
        );
    }
}
