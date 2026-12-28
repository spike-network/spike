//! Read-only, owner-bound selection of published official identities.

use super::{hex_prefix, identity::IdentityScope};
use crate::runtime::private_fs::{self, Inspect as _, InspectAt as _, PrivateOpen as _, Stat};
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::Dir;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: u64 = 1024;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;

pub(in crate::runtime) mod handoff;
pub mod maintenance;
pub use handoff::PreviousSelectionHandoff;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) version: u32,
    pub(super) scope: String,
    pub(super) identity: String,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileGuard {
    pub inode: [u64; 2],
    pub length: u64,
    pub sha256: String,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationGuard {
    pub transaction: String,
    pub storage_inode: [u64; 2],
    pub scope: String,
    pub identity: String,
    pub directory_inode: [u64; 2],
    pub directory_mode: u32,
    pub state: FileGuard,
    pub marker: FileGuard,
    pub candidate: FileGuard,
    pub previous: Option<FileGuard>,
}

pub struct Anchor {
    path: PathBuf,
    pub dir: Dir,
    inode: (u64, u64),
}

impl Anchor {
    pub fn from_file(path: PathBuf, file: cap_std::fs::File) -> Result<Self> {
        let metadata = file
            .stat()
            .map_err(|_| anyhow!("Identity directory unavailable"))?;
        ensure!(metadata.is_dir(), "Identity directory is unsafe");
        Ok(Self {
            path,
            inode: (metadata.dev(), metadata.ino()),
            dir: Dir::from_std_file(file.into_std()),
        })
    }

    pub fn child(&self, name: &str) -> Result<Option<Self>> {
        match self.dir.open_with(name, &directory_options()) {
            Ok(file) => Self::from_file(self.path.join(name), file).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(anyhow!("Identity directory unavailable or unsafe")),
        }
    }

    pub fn verify(&self) -> Result<()> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .directory()
            .open(&self.path)
            .map_err(|_| anyhow!("Identity directory changed"))?;
        let reopened = Self::from_file(self.path.clone(), cap_std::fs::File::from_std(file))?;
        ensure!(
            private(&reopened.dir.stat()?),
            "Identity directory is not private"
        );
        ensure!(reopened.inode == self.inode, "Identity directory changed");
        Ok(())
    }

    pub fn sync(&self) -> Result<()> {
        self.verify()?;
        private_fs::sync_directory(&self.dir)
            .map_err(|_| anyhow!("Sync identity directory failed"))?;
        self.verify()
    }

    pub fn try_clone(&self) -> Result<Self> {
        self.verify()?;
        Ok(Self {
            path: self.path.clone(),
            inode: self.inode,
            dir: self.dir.try_clone()?,
        })
    }

    pub(in crate::runtime) fn verify_path(&self, path: &Path) -> Result<()> {
        ensure!(
            path.canonicalize()
                .map_err(|_| anyhow!("Identity storage unavailable"))?
                == self.path,
            "Identity storage owner changed"
        );
        self.verify()
    }

    pub fn open_with(
        &self,
        name: impl AsRef<Path>,
        options: &cap_std::fs::OpenOptions,
    ) -> io::Result<cap_std::fs::File> {
        self.dir.open_with(name, options)
    }

    pub fn stat(&self) -> io::Result<Stat> {
        self.dir.stat()
    }

    pub fn stat_at(&self, name: impl AsRef<Path>) -> io::Result<Stat> {
        self.dir.stat_at(name)
    }

    pub fn is_entry_missing(&self, name: impl AsRef<Path>) -> bool {
        self.dir
            .stat_at(name)
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    pub fn entries(&self) -> io::Result<cap_std::fs::ReadDir> {
        self.dir.entries()
    }

    pub fn remove_file(&self, name: impl AsRef<Path>) -> io::Result<()> {
        self.dir.remove_file(name)
    }

    pub fn create_private_child(&self, name: &str) -> io::Result<()> {
        private_fs::create_private_dir(&self.dir, name)
    }

    pub(in crate::runtime::outbound::tailscale) fn remove_dir(
        &self,
        name: impl AsRef<Path>,
    ) -> io::Result<()> {
        self.dir.remove_dir(name)
    }

    pub(in crate::runtime::outbound::tailscale) fn remove_dir_all(
        &self,
        name: impl AsRef<Path>,
    ) -> io::Result<()> {
        self.dir.remove_dir_all(name)
    }

    pub(in crate::runtime::outbound::tailscale) fn rename_entry(
        &self,
        from: impl AsRef<Path>,
        to: impl AsRef<Path>,
    ) -> io::Result<()> {
        self.dir.rename(from, &self.dir, to)
    }

    #[cfg(windows)]
    pub(in crate::runtime::outbound::tailscale) fn rename_no_replace(
        &self,
        from: &str,
        to: &str,
    ) -> io::Result<()> {
        private_fs::rename_no_replace(&self.dir, from, to)
    }

    #[cfg(windows)]
    pub(in crate::runtime::outbound::tailscale) fn hard_link_entry(
        &self,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
    ) -> io::Result<()> {
        self.dir.hard_link(src, &self.dir, dst)
    }

    #[cfg(unix)]
    pub(in crate::runtime::outbound::tailscale) fn raw_fd(&self) -> std::os::fd::RawFd {
        self.dir.as_raw_fd()
    }

    fn read_record(&self, name: &str) -> Result<Option<(Record, RecordFingerprint)>> {
        read_record(&self.dir, name)
    }

    fn open_private_file(&self, name: &str, limit: u64) -> Result<Option<cap_std::fs::File>> {
        open_private_file(&self.dir, name, limit)
    }

    fn matches_file_name(&self, expected: &str) -> bool {
        self.path.file_name().is_some_and(|name| name == expected)
    }

    pub(super) fn file_name_string(&self) -> String {
        self.path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned()
    }
}

/// A lock this process takes for itself and never hands to a child.
pub struct ExclusiveLock(cap_std::fs::File);

impl ExclusiveLock {
    fn try_take(file: cap_std::fs::File) -> Option<Self> {
        private_fs::try_lock(&file).then_some(Self(file))
    }
}

impl std::ops::Deref for ExclusiveLock {
    type Target = cap_std::fs::File;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A child another thread forks shares every descriptor until it execs, so
/// closing alone would leave the lock held that long.
#[cfg(unix)]
impl Drop for ExclusiveLock {
    fn drop(&mut self) {
        private_fs::unlock(&self.0);
    }
}

/// Takes the registry writer lock shared by publication and maintenance.
pub fn lock_writer(registry: &Anchor) -> Result<ExclusiveLock> {
    let lock = registry.open_with(
        "spike-publication.lock",
        cap_std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .owner_only()
            .no_follow(),
    )?;
    let info = lock.stat()?;
    let named = registry.stat_at("spike-publication.lock")?;
    ensure!(
        info.is_file()
            && info.uid() == private_fs::current_owner()
            && info.mode() & 0o7777 == 0o600
            && info.nlink() == 1
            && info.len() == 0
            && info.dev() == named.dev()
            && info.ino() == named.ino(),
        "Registry writer lock is unsafe"
    );
    ExclusiveLock::try_take(lock).ok_or_else(|| anyhow!("Registry writer is already in use"))
}

/// The transient name a non-atomic selection exchange gives the displaced
/// record. Its presence means the exchange of `scope` has not finished, so
/// readers refuse the scope as they do a pending selection.
pub(super) fn exchange_name(scope: &str) -> String {
    format!(".{scope}.exchange")
}

pub fn exchange_settled(registry: &Anchor, scope: &str) -> bool {
    registry.is_entry_missing(exchange_name(scope))
}

/// Finishes an interrupted selection exchange of `scope` under the registry
/// writer lock. Windows exchanges the pending and public records by linking
/// the target to the transient name, renaming the source over the target and
/// renaming the transient name to the source. While both records still exist
/// the transient name is a second link and is removed, restoring the original
/// layout; once one is missing the transient name takes its place, completing
/// the exchange (or its rollback).
#[cfg(windows)]
pub fn settle_exchange(registry: &Anchor, scope: &str) -> Result<()> {
    let entry = |name: &str| match registry.stat_at(name) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(anyhow!("Identity registry unavailable")),
    };
    let temporary = exchange_name(scope);
    let Some(held) = entry(&temporary)? else {
        return Ok(());
    };
    ensure!(
        held.is_file() && private(&held),
        "Identity selection exchange is unsafe"
    );
    let pending = format!(".{scope}.pending");
    let public = format!("{scope}.json");
    registry.verify()?;
    match (entry(&pending)?, entry(&public)?) {
        (Some(first), Some(second)) => {
            ensure!(
                [first, second]
                    .iter()
                    .any(|named| (named.dev(), named.ino()) == (held.dev(), held.ino())),
                "Identity selection exchange is inconsistent"
            );
            registry.remove_file(&temporary)?;
        }
        (None, Some(_)) => registry.rename_no_replace(&temporary, &pending)?,
        (Some(_), None) => registry.rename_no_replace(&temporary, &public)?,
        (None, None) => return Err(anyhow!("Identity selection exchange is inconsistent")),
    }
    registry.sync()
}

fn directory_options() -> cap_std::fs::OpenOptions {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).directory();
    options
}

fn private(metadata: &Stat) -> bool {
    metadata.uid() == private_fs::current_owner() && metadata.mode() & 0o077 == 0
}

fn open_private_file(dir: &Dir, name: &str, limit: u64) -> Result<Option<cap_std::fs::File>> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).no_follow();
    let file = match dir.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(anyhow!("Identity file unavailable or unsafe")),
    };
    let metadata = file
        .stat()
        .map_err(|_| anyhow!("Identity file unavailable"))?;
    ensure!(
        metadata.is_file()
            && private(&metadata)
            && metadata.nlink() == 1
            && metadata.len() > 0
            && metadata.len() <= limit,
        "Identity file is unsafe or oversized"
    );
    let named = dir
        .stat_at(name)
        .map_err(|_| anyhow!("Identity file changed"))?;
    ensure!(
        named.is_file() && named.dev() == metadata.dev() && named.ino() == metadata.ino(),
        "Identity file changed"
    );
    Ok(Some(file))
}

#[derive(PartialEq, Eq)]
struct RecordFingerprint {
    inode: (u64, u64),
    digest: [u8; 32],
}

fn read_record(dir: &Dir, name: &str) -> Result<Option<(Record, RecordFingerprint)>> {
    let Some(mut file) = open_private_file(dir, name, MAX_RECORD_BYTES)? else {
        return Ok(None);
    };
    let before = file
        .stat()
        .map_err(|_| anyhow!("Identity registry unavailable"))?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("Identity registry unavailable"))?;
    let after = file
        .stat()
        .map_err(|_| anyhow!("Identity registry changed"))?;
    let named = dir
        .stat_at(name)
        .map_err(|_| anyhow!("Identity registry changed"))?;
    ensure!(
        bytes.len() as u64 == before.len()
            && before.len() == after.len()
            && before.modified()? == after.modified()?
            && private(&after)
            && after.nlink() == 1
            && before.mode() == after.mode()
            && named.is_file()
            && named.dev() == after.dev()
            && named.ino() == after.ino(),
        "Identity registry changed"
    );
    let record: Record =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("Identity registry is invalid"))?;
    ensure!(
        record.version == 1 && valid_hex(&record.scope, 64) && valid_hex(&record.identity, 32),
        "Identity registry version or binding is invalid"
    );
    Ok(Some((
        record,
        RecordFingerprint {
            inode: (after.dev(), after.ino()),
            digest: Sha256::digest(&bytes).into(),
        },
    )))
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Metadata only. Neither identity state nor its path is exposed to clients.
pub struct RegisteredIdentity {
    anchors: Vec<Anchor>,
    record_name: String,
    public_record_name: String,
    record: RecordFingerprint,
    binding: [u8; 32],
    candidate_only: bool,
    candidate_admitted: std::sync::atomic::AtomicBool,
    selection_handoff: std::sync::Mutex<Option<handoff::RelocationBinding>>,
}

pub struct IdentityWriter {
    file: std::sync::Arc<cap_std::fs::File>,
}

impl IdentityWriter {
    #[cfg(unix)]
    pub(super) fn inherit_in(&self, command: &mut tokio::process::Command) {
        let file = std::sync::Arc::clone(&self.file);
        // Only the forked daemon clears CLOEXEC. Other concurrently spawned
        // children must never inherit the host's identity lock descriptor.
        unsafe {
            command.pre_exec(move || {
                let fd = file.as_raw_fd();
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags == -1 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    /// The daemon runs in the host's kill-on-close job, so it never outlives
    /// the handle holding the lock and needs no copy of it.
    #[cfg(windows)]
    pub(super) fn inherit_in(&self, _command: &mut tokio::process::Command) {}

    pub(super) fn into_cleanup(self) -> super::ChildExitCleanup {
        super::ChildExitCleanup::new(move || {
            drop(self);
            Ok(())
        })
    }
}

impl RegisteredIdentity {
    fn is_candidate_only(&self) -> bool {
        self.candidate_only
            && !self
                .candidate_admitted
                .load(std::sync::atomic::Ordering::Acquire)
    }

    fn selected_record_name(&self) -> &str {
        if self.is_candidate_only() {
            &self.record_name
        } else {
            &self.public_record_name
        }
    }

    pub(super) fn track(self: &std::sync::Arc<Self>) -> Result<()> {
        handoff::track(self)
    }

    pub(super) fn admit_committed(
        self: &std::sync::Arc<Self>,
        guard: &RegistrationGuard,
        verify_journal: impl Fn() -> Result<()>,
    ) -> Result<()> {
        handoff::admit_committed(self, guard, verify_journal)
    }
    pub(super) fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn acquire_writer(&self) -> Result<IdentityWriter> {
        self.state_directory(&self.anchors[0].path)?;
        let identity = &self.anchors[4];
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .owner_only()
            .no_follow();
        let file = identity
            .open_with("spike-writer.lock", &options)
            .map_err(|_| anyhow!("Identity writer lock unavailable"))?;
        let metadata = file
            .stat()
            .map_err(|_| anyhow!("Identity writer lock unavailable"))?;
        ensure!(
            metadata.is_file()
                && private(&metadata)
                && metadata.nlink() == 1
                && metadata.len() == 0,
            "Identity writer lock is unsafe"
        );
        // Keep the inherited lock outside descriptors remapped for child stdio.
        #[cfg(unix)]
        let file = {
            let duplicate = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            ensure!(
                duplicate >= 3,
                "Identity writer lock descriptor unavailable"
            );
            let descriptor = unsafe { OwnedFd::from_raw_fd(duplicate) };
            cap_std::fs::File::from_std(std::fs::File::from(descriptor))
        };
        // flock is shared across fork; the daemon keeps the lease if its host
        // dies. A Windows lock ends with its handle, as does the daemon's job.
        ensure!(
            private_fs::try_lock(&file),
            "Registered identity is already in use or cannot be locked"
        );
        let named = identity
            .stat_at("spike-writer.lock")
            .map_err(|_| anyhow!("Identity writer lock changed"))?;
        ensure!(
            named.is_file() && named.dev() == metadata.dev() && named.ino() == metadata.ino(),
            "Identity writer lock changed"
        );
        self.state_directory(&self.anchors[0].path)?;
        Ok(IdentityWriter {
            file: std::sync::Arc::new(file),
        })
    }

    pub(in crate::runtime) fn state_directory(&self, state_root: &Path) -> Result<PathBuf> {
        self.checked_state_directory(state_root, false)
    }

    fn checked_state_directory(&self, state_root: &Path, prepared: bool) -> Result<PathBuf> {
        self.checked_state_directory_at(state_root, prepared, None)
    }

    fn checked_state_directory_at(
        &self,
        state_root: &Path,
        prepared: bool,
        selection: Option<&str>,
    ) -> Result<PathBuf> {
        ensure!(
            state_root
                .canonicalize()
                .map_err(|_| anyhow!("Identity storage unavailable"))?
                == self.anchors[0].path,
            "Registered identity cannot leave its runtime storage"
        );
        for anchor in &self.anchors {
            anchor.verify()?;
        }
        if let Some(selection) = selection {
            ensure!(
                self.anchors[2]
                    .read_record(selection)?
                    .is_some_and(|(_, record)| record == self.record),
                "Prepared selection record changed"
            );
        } else {
            self.verify_record_selection()?;
        }
        let identity = &self.anchors[4];
        if !prepared {
            ensure!(
                !self.is_candidate_only(),
                "Candidate identity requires a runtime commit handoff"
            );
            ensure!(
                identity.is_entry_missing("spike-pending-publication"),
                "Registered identity publication is not committed"
            );
        }
        ensure!(
            identity
                .open_private_file("tailscaled.state", MAX_STATE_BYTES)?
                .is_some(),
            "Registered identity state is missing"
        );
        Ok(identity.path.clone())
    }

    pub(super) fn verify_prepared(
        &self,
        state_root: &Path,
        guard: &RegistrationGuard,
    ) -> Result<()> {
        self.verify_prepared_at(state_root, guard, false)
    }

    pub(super) fn verify_exchanged_prepared(
        &self,
        state_root: &Path,
        guard: &RegistrationGuard,
    ) -> Result<()> {
        self.verify_prepared_at(state_root, guard, true)
    }

    fn verify_prepared_at(
        &self,
        state_root: &Path,
        guard: &RegistrationGuard,
        exchanged: bool,
    ) -> Result<()> {
        let public = format!("{}.json", guard.scope);
        self.checked_state_directory_at(state_root, true, exchanged.then_some(public.as_str()))?;
        self.verify_previous_selection_at(guard, exchanged)?;
        let root = self.anchors[0].stat()?;
        let identity = &self.anchors[4];
        let directory = identity.stat()?;
        ensure!(
            [root.dev(), root.ino()] == guard.storage_inode
                && [directory.dev(), directory.ino()] == guard.directory_inode
                && directory.mode() == guard.directory_mode
                && identity.matches_file_name(&guard.identity)
                && self.candidate_only
                && self.record_name == format!(".{}.pending", guard.scope)
                && [self.record.inode.0, self.record.inode.1] == guard.candidate.inode
                && hex::encode(self.record.digest) == guard.candidate.sha256,
            "Prepared identity binding changed"
        );
        for (name, expected, limit) in [
            ("tailscaled.state", &guard.state, MAX_STATE_BYTES),
            ("spike-pending-publication", &guard.marker, MAX_RECORD_BYTES),
        ] {
            let mut file = identity
                .open_private_file(name, limit)?
                .ok_or_else(|| anyhow!("Prepared identity artifact missing"))?;
            let before = file.stat()?;
            let mut digest = Sha256::new();
            let mut bytes = 0u64;
            let mut buffer = [0u8; 8192];
            let mut reader = (&mut file).take(limit + 1);
            loop {
                let count = reader.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                bytes += count as u64;
                digest.update(&buffer[..count]);
            }
            let after = file.stat()?;
            let named = identity.stat_at(name)?;
            ensure!(
                [before.dev(), before.ino()] == expected.inode
                    && [after.dev(), after.ino()] == expected.inode
                    && [named.dev(), named.ino()] == expected.inode
                    && named.is_file()
                    && private(&after)
                    && private(&named)
                    && after.nlink() == 1
                    && named.nlink() == 1
                    && before.mode() == after.mode()
                    && after.mode() == named.mode()
                    && before.modified()? == after.modified()?
                    && bytes == expected.length
                    && after.len() == bytes
                    && named.len() == bytes
                    && hex::encode(digest.finalize()) == expected.sha256,
                "Prepared identity artifact changed"
            );
        }
        self.checked_state_directory_at(state_root, true, exchanged.then_some(public.as_str()))?;
        self.verify_previous_selection_at(guard, exchanged)?;
        Ok(())
    }

    fn verify_previous_selection_at(
        &self,
        guard: &RegistrationGuard,
        exchanged: bool,
    ) -> Result<()> {
        let name = if exchanged {
            format!(".{}.pending", guard.scope)
        } else {
            format!("{}.json", guard.scope)
        };
        let current = self.anchors[2].read_record(&name)?;
        ensure!(
            match (current, &guard.previous) {
                (None, None) => true,
                (Some((record, fingerprint)), Some(previous)) => {
                    record.scope == guard.scope
                        && [fingerprint.inode.0, fingerprint.inode.1] == previous.inode
                        && hex::encode(fingerprint.digest) == previous.sha256
                }
                _ => false,
            },
            "Public identity selection changed during preparation"
        );
        Ok(())
    }
}

pub(super) fn resolve(
    owner: &Path,
    section_name: &str,
    control_url: &str,
    state_root: &Path,
) -> Result<Option<RegisteredIdentity>> {
    resolve_binding(owner, section_name, control_url, state_root, None)
}

pub(super) fn resolve_prepared(
    owner: &Path,
    section_name: &str,
    control_url: &str,
    state_root: &Path,
    guard: &RegistrationGuard,
) -> Result<Option<RegisteredIdentity>> {
    resolve_binding(owner, section_name, control_url, state_root, Some(guard))
}

fn resolve_binding(
    owner: &Path,
    section_name: &str,
    control_url: &str,
    state_root: &Path,
    candidate: Option<&RegistrationGuard>,
) -> Result<Option<RegisteredIdentity>> {
    let root = match std::fs::OpenOptions::new()
        .read(true)
        .directory()
        .open(state_root)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(anyhow!("Identity storage unavailable or unsafe")),
    };
    let root_path = state_root
        .canonicalize()
        .map_err(|_| anyhow!("Identity storage unavailable"))?;
    let root = Anchor::from_file(root_path, cap_std::fs::File::from_std(root))?;
    let Some(tail) = root.child("tailscale")? else {
        return Ok(None);
    };
    let Some(registry) = tail.child("registry-v1")? else {
        return Ok(None);
    };
    let scope = IdentityScope::new(owner, section_name, control_url)?;
    let scope_name = hex_prefix(&scope.0, 64);
    if candidate.is_none() {
        ensure!(
            registry.is_entry_missing(format!(".{scope_name}.pending")),
            "Identity preparation requires a commit or recovery handoff"
        );
    }
    ensure!(
        exchange_settled(&registry, &scope_name),
        "Identity selection exchange requires recovery"
    );
    let record_name = if let Some(guard) = candidate {
        ensure!(
            guard.scope == scope_name,
            "Prepared identity scope mismatch"
        );
        format!(".{scope_name}.pending")
    } else {
        format!("{scope_name}.json")
    };
    let Some((record, fingerprint)) = registry.read_record(&record_name)? else {
        return Ok(None);
    };
    ensure!(
        record.scope == scope_name,
        "Identity registry scope mismatch"
    );
    let identities = tail
        .child("registered-v1")?
        .ok_or_else(|| anyhow!("Registered identities unavailable"))?;
    let identity = identities
        .child(&record.identity)?
        .ok_or_else(|| anyhow!("Registered identity unavailable"))?;
    let mut digest = Sha256::new();
    digest.update(b"spike-tailscale-registered-binding-v1\0");
    digest.update(scope.0);
    digest.update(record.identity.as_bytes());
    let result = RegisteredIdentity {
        anchors: vec![root, tail, registry, identities, identity],
        record_name,
        public_record_name: format!("{scope_name}.json"),
        record: fingerprint,
        binding: digest.finalize().into(),
        candidate_only: candidate.is_some(),
        candidate_admitted: std::sync::atomic::AtomicBool::new(false),
        selection_handoff: std::sync::Mutex::new(None),
    };
    result.checked_state_directory(state_root, candidate.is_some())?;
    if let Some(guard) = candidate {
        result.verify_prepared(state_root, guard)?;
    }
    Ok(Some(result))
}

#[cfg(all(unix, any(test, feature = "test-support")))]
pub mod fixtures {
    use super::super::TailscaleConfig;
    use super::*;
    use crate::runtime::directories::ensure_private_directory;
    use std::os::unix::fs::PermissionsExt;

    /// Acquires once a lock its holder just released is free. A child forked
    /// by a concurrent test shares every descriptor until it execs, so only a
    /// lasting lock means the holder leaked it.
    pub fn released_writer(identity: &RegisteredIdentity) -> IdentityWriter {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match identity.acquire_writer() {
                Ok(writer) => return writer,
                Err(error) => assert!(std::time::Instant::now() < deadline, "{error}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn private_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub fn install_fixture(
        owner: &Path,
        config: &TailscaleConfig,
        state_root: &Path,
        id: &str,
    ) -> (PathBuf, PathBuf) {
        assert!(valid_hex(id, 32));
        let scope = hex_prefix(
            &IdentityScope::new(owner, &config.section_name, &config.control_url)
                .unwrap()
                .0,
            64,
        );
        let tail = state_root.join("tailscale");
        let registry = tail.join("registry-v1");
        let identity = tail.join("registered-v1").join(id);
        ensure_private_directory(&registry).unwrap();
        ensure_private_directory(&identity).unwrap();
        let record = registry.join(format!("{scope}.json"));
        private_write(
            &record,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1, "scope": scope, "identity": id,
            }))
            .unwrap(),
        );
        private_write(&identity.join("tailscaled.state"), b"mock-official-state");
        (record, identity)
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::super::TailscaleConfig;
    use super::*;
    use crate::runtime::directories::ensure_private_directory;
    use crate::runtime::editor_storage::tests::Fixture;
    use crate::runtime::outbound::tailscale::{authorization, config_from_profile};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Arc;

    fn config(realm: &str) -> Arc<TailscaleConfig> {
        let profile = crate::profile::parse_str(
            &format!("[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url={realm}\n"),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        config_from_profile(&profile, "mock-tailnet").unwrap()
    }

    pub(crate) use super::fixtures::{install_fixture, private_write, released_writer};

    fn owner(fixture: &Fixture, name: &str) -> PathBuf {
        let path = fixture.parent.join(name);
        std::fs::write(&path, "mock-profile").unwrap();
        path
    }

    #[test]
    fn registry_writer_lock_ends_with_its_holder_despite_forked_copies() {
        let fixture = Fixture::new();
        let directory = fixture.active.state_dir.join("mock-registry");
        ensure_private_directory(&directory).unwrap();
        let registry = Anchor::from_file(
            directory.clone(),
            cap_std::fs::File::from_std(std::fs::File::open(&directory).unwrap()),
        )
        .unwrap();
        let writer = lock_writer(&registry).unwrap();
        // A child forked meanwhile holds a copy like this one until it execs.
        let forked = writer.try_clone().unwrap();
        drop(writer);
        assert!(lock_writer(&registry).is_ok());
        drop(forked);
    }

    #[tokio::test]
    async fn registered_writer_child_retains_lock_after_host_descriptor_is_closed() {
        let fixture = Fixture::new();
        let owner = owner(&fixture, "Owner.conf");
        let config = config("https://control.example.test");
        install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "11111111111111111111111111111111",
        );
        let identity = resolve(
            &owner,
            &config.section_name,
            &config.control_url,
            &fixture.active.state_dir,
        )
        .unwrap()
        .unwrap();
        let writer = identity.acquire_writer().unwrap();
        let mut command = tokio::process::Command::new("/bin/sleep");
        command.arg("30").kill_on_drop(true);
        writer.inherit_in(&mut command);
        drop(writer);
        // Spawning returns after the child's exec, so from here on only the
        // child can hold the lock.
        let mut child = command.spawn().unwrap();
        drop(command);
        let retained = identity.acquire_writer().is_err();
        let alive = child.try_wait().unwrap().is_none();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        assert!(alive, "mock daemon must still own its inherited descriptor");
        assert!(retained, "host descriptor close released a live child lock");
        drop(released_writer(&identity));
    }

    #[tokio::test]
    async fn registered_writer_does_not_leak_into_unrelated_children() {
        let fixture = Fixture::new();
        let owner = owner(&fixture, "Owner.conf");
        let config = config("https://control.example.test");
        install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "11111111111111111111111111111111",
        );
        let identity = resolve(
            &owner,
            &config.section_name,
            &config.control_url,
            &fixture.active.state_dir,
        )
        .unwrap()
        .unwrap();
        let writer = identity.acquire_writer().unwrap();
        let mut child = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        drop(writer);
        // Concurrent tests can fork while our descriptor is still open. Those
        // children retain it until exec; they must not keep it for their lifetime.
        // A blocking lock on a fresh descriptor waits for exactly those holders.
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true);
        let lock = identity.anchors[4]
            .dir
            .open_with("spike-writer.lock", &options)
            .unwrap()
            .into_std();
        let (locked, released) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
            // Unlocked before closing, so no child forked meanwhile keeps it.
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
            drop(lock);
            let _ = locked.send(result);
        });
        let released = tokio::time::timeout(std::time::Duration::from_secs(2), released).await;
        let competing = identity.acquire_writer();
        let alive = child.try_wait().unwrap().is_none();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        assert!(alive);
        assert!(
            matches!(released, Ok(Ok(0))),
            "unrelated child inherited the host lock"
        );
        assert!(competing.is_ok());
    }

    #[test]
    fn registered_identity_absence_preserves_legacy_keys_and_does_not_create_registry() {
        let fixture = Fixture::new();
        let owner = owner(&fixture, "Owner.conf");
        let config = config("https://control.example.test");
        let bound = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        assert_eq!(config.identity_digest, bound.identity_digest);
        assert_eq!(config.config_digest, bound.config_digest);
        assert_eq!(config.history_fingerprint(), bound.history_fingerprint());
        assert!(bound.registered_identity.is_none());
        assert!(!fixture.active.state_dir.join("tailscale").exists());
        std::fs::set_permissions(
            &fixture.active.state_dir,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap()
                .registered_identity
                .is_none()
        );
        assert_eq!(
            bound.state_directory(&fixture.active).unwrap(),
            fixture
                .active
                .state_dir
                .join("tailscale")
                .join(hex_prefix(&config.identity_digest, 32))
        );
    }

    #[test]
    fn registered_identity_selects_published_state_and_changes_pool_and_health_keys() {
        let fixture = Fixture::new();
        let owner = owner(&fixture, "Owner.conf");
        let config = config("https://control.example.test");
        let (record, identity) = install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "11111111111111111111111111111111",
        );
        let bound = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        assert_eq!(bound.state_directory(&fixture.active).unwrap(), identity);
        assert_eq!(config.identity_digest, bound.identity_digest);
        assert_ne!(config.config_digest, bound.config_digest);
        assert_ne!(config.history_fingerprint(), bound.history_fingerprint());
        assert!(!format!("{bound:?}").contains("11111111111111111111111111111111"));
        private_write(
            &identity.join("tailscaled.state"),
            b"mock-daemon-updated-state",
        );
        assert_eq!(bound.state_directory(&fixture.active).unwrap(), identity);
        install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "22222222222222222222222222222222",
        );
        assert!(bound.state_directory(&fixture.active).is_err());
        let replacement = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        assert_ne!(bound.config_digest, replacement.config_digest);
        assert_ne!(
            bound.history_fingerprint(),
            replacement.history_fingerprint()
        );
        assert!(record.exists() && identity.exists());
        assert!(
            authorization::DraftAuthorization::new(
                bound,
                fixture.active.clone(),
                Default::default(),
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn registered_identity_binds_configuration_section_and_control_realm() {
        let fixture = Fixture::new();
        let owner = owner(&fixture, "Owner.conf");
        let config = config("https://control.example.test/service?tenant=mock-a");
        let (record, _) = install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "11111111111111111111111111111111",
        );
        let alias = fixture.parent.join("Alias.conf");
        symlink(&owner, &alias).unwrap();
        assert!(
            resolve(
                &alias,
                &config.section_name,
                &config.control_url,
                &fixture.active.state_dir,
            )
            .unwrap()
            .is_some()
        );
        let equivalent = self::config("https://CONTROL.example.test:443/service?tenant=mock-a");
        assert!(
            resolve(
                &owner,
                &equivalent.section_name,
                &equivalent.control_url,
                &fixture.active.state_dir,
            )
            .unwrap()
            .is_some()
        );
        let other_owner = self::owner(&fixture, "Other.conf");
        assert!(
            resolve(
                &other_owner,
                &config.section_name,
                &config.control_url,
                &fixture.active.state_dir,
            )
            .unwrap()
            .is_none()
        );
        let other_realm = self::config("https://control.example.test/service?tenant=mock-b");
        assert!(
            resolve(
                &owner,
                &other_realm.section_name,
                &other_realm.control_url,
                &fixture.active.state_dir,
            )
            .unwrap()
            .is_none()
        );
        let mut other_section = (*config).clone();
        other_section.section_name = "other-tailnet".into();
        assert!(
            resolve(
                &owner,
                &other_section.section_name,
                &other_section.control_url,
                &fixture.active.state_dir,
            )
            .unwrap()
            .is_none()
        );
        let copied_name = hex_prefix(
            &IdentityScope::new(&other_owner, &config.section_name, &config.control_url)
                .unwrap()
                .0,
            64,
        );
        private_write(
            &record.parent().unwrap().join(format!("{copied_name}.json")),
            &std::fs::read(&record).unwrap(),
        );
        assert!(
            resolve(
                &other_owner,
                &config.section_name,
                &config.control_url,
                &fixture.active.state_dir,
            )
            .is_err()
        );
    }

    #[test]
    fn registered_identity_rejects_unsafe_records_and_state_without_legacy_fallback() {
        for kind in [
            "record-symlink",
            "record-public",
            "record-hardlink",
            "record-empty",
            "record-oversized",
            "version",
            "unknown-field",
            "traversal",
            "state-missing",
            "state-symlink",
            "state-public",
            "state-hardlink",
            "state-empty",
            "state-oversized",
            "directory-symlink",
            "root-public",
            "registry-public",
            "identity-public",
        ] {
            let fixture = Fixture::new();
            let owner = owner(&fixture, "Owner.conf");
            let config = config("https://control.example.test");
            let (record, identity) = install_fixture(
                &owner,
                &config,
                &fixture.active.state_dir,
                "11111111111111111111111111111111",
            );
            let state = identity.join("tailscaled.state");
            match kind {
                "record-symlink" => {
                    std::fs::remove_file(&record).unwrap();
                    symlink(&owner, &record).unwrap();
                }
                "record-public" => {
                    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o644))
                        .unwrap()
                }
                "record-hardlink" => {
                    std::fs::hard_link(&record, record.with_extension("alias")).unwrap()
                }
                "record-empty" => private_write(&record, b""),
                "record-oversized" => private_write(&record, &[b' '; 1025]),
                "version" | "unknown-field" | "traversal" => {
                    let mut json: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
                    match kind {
                        "version" => json["version"] = 2.into(),
                        "unknown-field" => json["unexpected"] = true.into(),
                        _ => json["identity"] = "../mock-state".into(),
                    }
                    private_write(&record, &serde_json::to_vec(&json).unwrap());
                }
                "state-missing" => std::fs::remove_file(&state).unwrap(),
                "state-symlink" => {
                    std::fs::remove_file(&state).unwrap();
                    symlink(&owner, &state).unwrap();
                }
                "state-public" => {
                    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644))
                        .unwrap()
                }
                "state-hardlink" => {
                    std::fs::hard_link(&state, identity.join("alias.state")).unwrap()
                }
                "state-empty" => private_write(&state, b""),
                "state-oversized" => std::fs::OpenOptions::new()
                    .write(true)
                    .open(&state)
                    .unwrap()
                    .set_len(MAX_STATE_BYTES + 1)
                    .unwrap(),
                "directory-symlink" => {
                    let moved = fixture.parent.join("moved-identity");
                    std::fs::rename(&identity, &moved).unwrap();
                    symlink(moved, &identity).unwrap();
                }
                "root-public" => std::fs::set_permissions(
                    &fixture.active.state_dir,
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap(),
                "registry-public" => std::fs::set_permissions(
                    record.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap(),
                "identity-public" => {
                    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o755))
                        .unwrap()
                }
                _ => unreachable!(),
            }
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_err(),
                "accepted {kind}"
            );
            assert!(
                !fixture
                    .active
                    .state_dir
                    .join("tailscale")
                    .join(hex_prefix(&config.identity_digest, 32))
                    .exists()
            );
            assert_eq!(std::fs::read_to_string(&owner).unwrap(), "mock-profile");
        }
    }

    #[test]
    fn registered_identity_rejects_compiled_record_directory_replacement_and_editor_storage() {
        for changed in ["record", "registry", "identity", "root", "editor"] {
            let fixture = Fixture::new();
            let owner = owner(&fixture, "Owner.conf");
            let config = config("https://control.example.test");
            let (record, identity) = install_fixture(
                &owner,
                &config,
                &fixture.active.state_dir,
                "11111111111111111111111111111111",
            );
            let bound = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            if changed == "editor" {
                let mut storage =
                    crate::runtime::ProxyEditorStorage::create(&fixture.parent, &fixture.active)
                        .unwrap();
                let lease = storage.lease().unwrap();
                assert!(bound.state_directory(lease.directories()).is_err());
                drop(lease);
                storage.cleanup().unwrap();
                continue;
            }
            let path = match changed {
                "record" => record,
                "registry" => record.parent().unwrap().to_path_buf(),
                "identity" => identity,
                _ => fixture.active.state_dir.clone(),
            };
            let moved = fixture.parent.join("held-entry");
            std::fs::rename(&path, &moved).unwrap();
            if changed == "record" {
                private_write(&path, &std::fs::read(&moved).unwrap());
            } else {
                ensure_private_directory(&path).unwrap();
            }
            assert!(
                bound.state_directory(&fixture.active).is_err(),
                "accepted replaced {changed}"
            );
            assert!(moved.exists());
        }
    }
}
