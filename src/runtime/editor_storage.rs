//! Explicit ownership of private storage for an unsaved-node test session.

use super::RuntimeDirectories;
use anyhow::{Context, Result, ensure};
use cap_std::fs::{Dir, DirBuilder, DirBuilderExt, MetadataExt};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

struct PinnedDirectory {
    path: PathBuf,
    handle: Dir,
}

impl PinnedDirectory {
    fn open(path: PathBuf) -> Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .context("Open editor storage directory")?;
        let pinned = Self {
            path,
            handle: Dir::from_std_file(handle),
        };
        pinned.verify(false)?;
        Ok(pinned)
    }

    fn verify(&self, missing_allowed: bool) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let actual = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if missing_allowed && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error).context("Inspect editor storage directory"),
        };
        let held = self
            .handle
            .dir_metadata()
            .context("Inspect pinned editor storage directory")?;
        ensure!(
            actual.is_dir() && actual.dev() == held.dev() && actual.ino() == held.ino(),
            "Editor storage directory identity changed"
        );
        ensure!(
            actual.mode() & 0o077 == 0 && actual.uid() == unsafe { libc::geteuid() },
            "Editor storage directories must be private and owned by the current user"
        );
        Ok(())
    }
}

struct Storage {
    parent: PinnedDirectory,
    root: PinnedDirectory,
    children: Vec<PinnedDirectory>,
    directories: RuntimeDirectories,
    failed: AtomicBool,
}

impl Storage {
    fn verify(&self, cleaning: bool) -> Result<()> {
        self.parent.verify(false)?;
        self.root.verify(false)?;
        for child in &self.children {
            child.verify(cleaning)?;
        }
        Ok(())
    }
}

/// Sole cleanup authority. Drop deliberately preserves the storage tree.
/// Leases must follow every user of its paths, including background reapers.
pub struct ProxyEditorStorage {
    storage: Option<Arc<Storage>>,
    cleaning: bool,
}

/// Keeps directory handles alive and prevents cleanup while storage is in use.
#[derive(Clone)]
pub struct ProxyEditorStorageLease(Arc<Storage>);

impl ProxyEditorStorage {
    /// Create a unique 0700 tree below an existing private, current-user parent.
    /// Does not create the parent, attach a runtime or start any operation.
    pub fn create(parent: &Path, active: &RuntimeDirectories) -> Result<Self> {
        ensure!(
            parent.is_absolute(),
            "Editor storage parent must be absolute"
        );
        let parent = PinnedDirectory::open(
            parent
                .canonicalize()
                .context("Resolve editor storage parent")?,
        )?;
        let name = format!("spike-editor-{:032x}", rand::random::<u128>());
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        parent
            .handle
            .create_dir_with(&name, &builder)
            .context("Create private editor storage root")?;
        let root_path = parent.path.join(&name);
        let root_handle = parent
            .handle
            .open_dir(&name)
            .context("Pin private editor storage root")?;
        let root = PinnedDirectory {
            path: root_path.clone(),
            handle: root_handle,
        };
        parent.verify(false)?;
        root.verify(false)?;
        let initialize = || -> Result<(RuntimeDirectories, Vec<PinnedDirectory>)> {
            parent.verify(false)?;
            root.verify(false)?;
            let mut children = Vec::new();
            for name in ["cache", "state", "runtime"] {
                root.handle
                    .create_dir_with(name, &builder)
                    .context("Create private editor storage child")?;
                children.push(PinnedDirectory {
                    path: root_path.join(name),
                    handle: root.handle.open_dir(name)?,
                });
            }
            let directories = RuntimeDirectories {
                cache_dir: root_path.join("cache"),
                state_dir: root_path.join("state"),
                runtime_dir: root_path.join("runtime"),
            };
            directories.validate_editor_isolation(active)?;
            for child in &children {
                child.verify(false)?;
            }
            Ok((directories, children))
        };
        let (directories, children) = match initialize() {
            Ok(initialized) => initialized,
            Err(error) => {
                // Construction started no users; only the held root may be removed.
                parent.verify(false)?;
                root.verify(false)?;
                root.handle
                    .remove_open_dir_all()
                    .context("Remove uninitialized editor storage")?;
                return Err(error);
            }
        };
        Ok(Self {
            storage: Some(Arc::new(Storage {
                parent,
                root,
                children,
                directories,
                failed: AtomicBool::new(false),
            })),
            cleaning: false,
        })
    }

    pub fn lease(&self) -> Result<ProxyEditorStorageLease> {
        ensure!(!self.cleaning, "Editor storage cleanup has started");
        let storage = self.storage.as_ref().context("Editor storage is removed")?;
        storage.verify(false)?;
        ensure!(
            !storage.failed.load(Ordering::Acquire),
            "Editor storage retirement was not acknowledged"
        );
        Ok(ProxyEditorStorageLease(Arc::clone(storage)))
    }

    pub(crate) fn verify_lease(&self, lease: &ProxyEditorStorageLease) -> Result<()> {
        let current = self.lease()?;
        lease.verify()?;
        ensure!(
            Arc::ptr_eq(&current.0, &lease.0),
            "Editor storage belongs to another session"
        );
        Ok(())
    }

    /// Explicitly remove storage only after every lease has been released.
    /// Failed teardown permanently preserves it; partial filesystem failure
    /// retains cleanup authority and permits a later cleanup retry.
    pub fn cleanup(&mut self) -> Result<()> {
        let Some(storage) = self.storage.as_mut() else {
            return Ok(());
        };
        let storage = Arc::get_mut(storage).context("Editor storage is still leased")?;
        ensure!(
            !storage.failed.load(Ordering::Acquire),
            "Editor storage retirement was not acknowledged"
        );
        storage.verify(self.cleaning)?;
        self.cleaning = true;
        storage
            .root
            .handle
            .try_clone()?
            .remove_open_dir_all()
            .context("Remove owned editor storage")?;
        self.storage.take();
        Ok(())
    }
}

impl ProxyEditorStorageLease {
    pub fn directories(&self) -> &RuntimeDirectories {
        &self.0.directories
    }

    pub fn verify(&self) -> Result<()> {
        self.verify_paths()?;
        ensure!(
            !self.0.failed.load(Ordering::Acquire),
            "Editor storage retirement was not acknowledged"
        );
        Ok(())
    }

    pub(crate) fn verify_paths(&self) -> Result<()> {
        self.0.verify(false)
    }

    pub(crate) fn mark_failed(&self) {
        self.0.failed.store(true, Ordering::Release);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};

    pub(crate) struct Fixture {
        pub(crate) parent: PathBuf,
        pub(crate) active: RuntimeDirectories,
    }

    impl Fixture {
        pub(crate) fn new() -> Self {
            // Keep real Unix-socket fixtures below macOS's sockaddr path limit.
            let path = Path::new("/tmp").join(format!("se-test-{:016x}", rand::random::<u64>()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            let parent = path.canonicalize().unwrap();
            let active = RuntimeDirectories {
                cache_dir: parent.join("active-cache"),
                state_dir: parent.join("active-state"),
                runtime_dir: parent.join("active-runtime"),
            };
            active.prepare().unwrap();
            Self { parent, active }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.parent).unwrap();
        }
    }

    #[test]
    fn editor_storage_verifies_the_owner_identity_of_a_lease() {
        let fixture = Fixture::new();
        let mut first = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let mut second = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = first.lease().unwrap();
        first.verify_lease(&lease).unwrap();
        assert!(second.verify_lease(&lease).is_err());
        drop(lease);
        first.cleanup().unwrap();
        second.cleanup().unwrap();
    }

    #[test]
    fn editor_storage_leases_gate_explicit_cleanup_and_preserve_active_files() {
        let fixture = Fixture::new();
        let sentinel = fixture.active.state_dir.join("mock-state");
        std::fs::write(&sentinel, b"mock-active-state").unwrap();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let second = lease.clone();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        for directory in &lease.0.children {
            assert_eq!(
                directory.handle.dir_metadata().unwrap().mode() & 0o777,
                0o700
            );
        }
        assert!(owner.cleanup().is_err());
        drop(lease);
        assert!(owner.cleanup().is_err());
        drop(second);
        owner.cleanup().unwrap();
        owner.cleanup().unwrap();
        assert!(owner.lease().is_err());
        assert!(!root.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"mock-active-state");
    }

    #[test]
    fn editor_storage_drop_preserves_a_cancelled_operation_tree() {
        let fixture = Fixture::new();
        let owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let sentinel = lease.directories().state_dir.join("mock-state");
        std::fs::write(&sentinel, b"mock-retained-state").unwrap();
        drop(owner);
        lease.verify().unwrap();
        assert!(sentinel.exists());
        drop(lease);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"mock-retained-state");
    }

    #[test]
    fn editor_storage_replaced_root_is_preserved_until_identity_is_restored() {
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let moved = fixture.parent.join("held-root");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let foreign = root.join("mock-foreign-state");
        std::fs::write(&foreign, b"preserve").unwrap();
        assert!(lease.verify().is_err());
        drop(lease);
        assert!(owner.cleanup().is_err());
        assert_eq!(std::fs::read(&foreign).unwrap(), b"preserve");
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::rename(&moved, &root).unwrap();
        owner.cleanup().unwrap();
    }

    #[test]
    fn editor_storage_replaced_child_and_parent_are_not_deleted() {
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let cache = lease.directories().cache_dir.clone();
        let moved = cache.with_file_name("held-cache");
        std::fs::rename(&cache, &moved).unwrap();
        symlink(&fixture.active.cache_dir, &cache).unwrap();
        let sentinel = fixture.active.cache_dir.join("mock-state");
        std::fs::write(&sentinel, b"preserve").unwrap();
        assert!(lease.verify().is_err());
        drop(lease);
        assert!(owner.cleanup().is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve");
        std::fs::remove_file(&cache).unwrap();
        std::fs::rename(&moved, &cache).unwrap();
        let moved_parent = fixture.parent.with_extension("held");
        std::fs::rename(&fixture.parent, &moved_parent).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&fixture.parent)
            .unwrap();
        let foreign = fixture.parent.join("mock-foreign-state");
        std::fs::write(&foreign, b"preserve-parent").unwrap();
        assert!(owner.lease().is_err());
        assert!(owner.cleanup().is_err());
        assert_eq!(std::fs::read(&foreign).unwrap(), b"preserve-parent");
        std::fs::remove_dir_all(&fixture.parent).unwrap();
        std::fs::rename(&moved_parent, &fixture.parent).unwrap();
        owner.cleanup().unwrap();
    }

    #[test]
    fn editor_storage_cleanup_does_not_follow_nested_symlinks() {
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let external = fixture.active.state_dir.join("mock-external-state");
        std::fs::write(&external, b"preserve-external").unwrap();
        symlink(
            &fixture.active.state_dir,
            lease.directories().state_dir.join("external"),
        )
        .unwrap();
        let nested = lease.directories().cache_dir.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("mock-cache"), b"mock-cache").unwrap();
        let socket = std::os::unix::net::UnixListener::bind(
            lease.directories().runtime_dir.join("mock.sock"),
        )
        .unwrap();
        drop(socket);
        drop(lease);
        owner.cleanup().unwrap();
        assert_eq!(std::fs::read(&external).unwrap(), b"preserve-external");
    }

    #[test]
    fn editor_storage_rejects_unsafe_parents_and_cleans_failed_initialization() {
        let fixture = Fixture::new();
        assert!(ProxyEditorStorage::create(Path::new("relative"), &fixture.active).is_err());
        std::fs::set_permissions(&fixture.parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ProxyEditorStorage::create(&fixture.parent, &fixture.active).is_err());
        std::fs::set_permissions(&fixture.parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sentinel = fixture.active.cache_dir.join("mock-cache");
        std::fs::write(&sentinel, b"preserve-cache").unwrap();
        assert!(ProxyEditorStorage::create(&fixture.active.cache_dir, &fixture.active).is_err());
        assert_eq!(
            std::fs::read_dir(&fixture.active.cache_dir)
                .unwrap()
                .count(),
            1
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve-cache");
    }

    #[test]
    fn editor_storage_partial_cleanup_failure_can_be_retried_without_new_leases() {
        // Root bypasses mode-bit denial, so this fixture needs an unprivileged UID.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        struct RestorePermissions<'a>(&'a Path);
        impl Drop for RestorePermissions<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            }
        }
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let blocked = lease.directories().state_dir.join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        let restore = RestorePermissions(&blocked);
        std::fs::write(blocked.join("mock-state"), b"mock-state").unwrap();
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
        drop(lease);
        assert!(owner.cleanup().is_err());
        assert!(owner.cleaning);
        assert!(owner.lease().is_err());
        drop(restore);
        owner.cleanup().unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn editor_storage_failed_retirement_survives_release_of_all_leases() {
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        lease.mark_failed();
        assert!(lease.verify().is_err());
        drop(lease);
        assert!(owner.cleanup().is_err());
        assert!(owner.lease().is_err());
        assert!(root.exists());
    }
}
