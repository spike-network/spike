//! Explicit ownership of private storage for an unsaved-node test session.

use crate::runtime::RuntimeDirectories;
use anyhow::{Context, Result, ensure};
use cap_std::fs::Dir;
#[cfg(unix)]
use cap_std::fs::{DirBuilder, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
use spike_fs::windows;
#[cfg(windows)]
use windows::open_directory;

const ROOT_PREFIX: &str = "spike-editor-";

struct PinnedDirectory {
    path: PathBuf,
    handle: Dir,
    require_private: bool,
}

impl PinnedDirectory {
    fn open(path: PathBuf) -> Result<Self> {
        Self::open_with_privacy(path, true)
    }

    fn open_with_privacy(path: PathBuf, require_private: bool) -> Result<Self> {
        let handle = open_directory(&path).context("Open editor storage directory")?;
        let pinned = Self {
            path,
            handle: Dir::from_std_file(handle),
            require_private,
        };
        pinned.verify(false)?;
        Ok(pinned)
    }

    #[cfg(unix)]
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
        if self.require_private {
            ensure!(
                actual.mode() & 0o077 == 0 && actual.uid() == unsafe { libc::geteuid() },
                "Editor storage directories must be private and owned by the current user"
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    fn verify(&self, missing_allowed: bool) -> Result<()> {
        let actual = match open_directory(&self.path) {
            Ok(actual) => actual,
            Err(error) if missing_allowed && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error).context("Inspect editor storage directory"),
        };
        ensure!(
            windows::same_directory(&actual, &self.handle)
                .context("Inspect pinned editor storage directory")?,
            "Editor storage directory identity changed"
        );
        if self.require_private {
            ensure!(
                windows::is_private(&self.handle)
                    .context("Inspect editor storage directory access")?,
                "Editor storage directories must be private and owned by the current user"
            );
        }
        Ok(())
    }

    /// Create a private directory named `name` below this one and pin it.
    fn create_private_child(&self, name: &str) -> std::io::Result<Self> {
        let path = self.path.join(name);
        #[cfg(unix)]
        let handle = {
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            self.handle.create_dir_with(name, &builder)?;
            self.handle.open_dir(name)?
        };
        #[cfg(windows)]
        let handle = {
            windows::create_private_directory(&path)?;
            Dir::from_std_file(open_directory(&path)?)
        };
        Ok(Self {
            path,
            handle,
            require_private: true,
        })
    }

    fn remove_all(self) -> std::io::Result<()> {
        self.handle.remove_open_dir_all()
    }

    fn remove_all_cloned(&self) -> std::io::Result<()> {
        self.handle.try_clone()?.remove_open_dir_all()
    }

    fn open_private_tailscale_identity(&self, identity: &str) -> Result<Dir> {
        use crate::runtime::private_fs::{self, Inspect as _, PrivateOpen as _};
        let open_child = |parent: &Dir, name: &str| -> Result<Dir> {
            let mut options = cap_std::fs::OpenOptions::new();
            options.read(true).directory();
            let file = parent
                .open_with(name, &options)
                .context("Open private identity directory")?;
            let metadata = file.stat()?;
            ensure!(
                metadata.is_dir()
                    && metadata.mode() & 0o077 == 0
                    && metadata.uid() == private_fs::current_owner(),
                "Identity directory is not private"
            );
            Ok(Dir::from_std_file(file.into_std()))
        };
        let tailscale = open_child(&self.handle, "tailscale")?;
        open_child(&tailscale, identity)
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

struct Storage {
    parent: PinnedDirectory,
    parent_lease: Option<ProxyEditorStorageLease>,
    root: PinnedDirectory,
    children: Vec<PinnedDirectory>,
    directories: RuntimeDirectories,
    failed: AtomicBool,
}

impl Storage {
    fn verify(&self, cleaning: bool) -> Result<()> {
        if let Some(parent) = &self.parent_lease {
            parent.verify()?;
        }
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
        Self::create_at(parent, active, None)
    }

    pub fn create_temporary(active: &RuntimeDirectories) -> Result<Self> {
        Self::create_in_temporary_parent(&std::env::temp_dir(), active)
    }

    /// Whether `path` lies in a tree made by [`Self::create_temporary`].
    pub(crate) fn is_temporary_path(path: &Path) -> bool {
        std::env::temp_dir()
            .canonicalize()
            .ok()
            .and_then(|base| path.strip_prefix(base).ok()?.components().next())
            .is_some_and(|root| {
                root.as_os_str()
                    .as_encoded_bytes()
                    .starts_with(ROOT_PREFIX.as_bytes())
            })
    }

    fn create_in_temporary_parent(parent: &Path, active: &RuntimeDirectories) -> Result<Self> {
        // The OS temporary base may be shared (e.g. /tmp). Only this base is
        // exempt from private permissions; every newly created directory is 0700.
        let parent = PinnedDirectory::open_with_privacy(
            parent
                .canonicalize()
                .context("Resolve temporary editor storage base")?,
            false,
        )?;
        Self::create_at(parent, active, None)
    }

    pub fn create_child(
        parent_lease: ProxyEditorStorageLease,
        active: &RuntimeDirectories,
    ) -> Result<Self> {
        parent_lease.verify()?;
        let parent = PinnedDirectory::open(parent_lease.directories().runtime_dir.clone())?;
        Self::create_at(parent, active, Some(parent_lease))
    }

    fn create_at(
        parent: PinnedDirectory,
        active: &RuntimeDirectories,
        parent_lease: Option<ProxyEditorStorageLease>,
    ) -> Result<Self> {
        let name = format!("{ROOT_PREFIX}{:032x}", rand::random::<u128>());
        let root = parent
            .create_private_child(&name)
            .context("Create private editor storage root")?;
        let root_path = root.path.clone();
        parent.verify(false)?;
        root.verify(false)?;
        let initialize = || -> Result<(RuntimeDirectories, Vec<PinnedDirectory>)> {
            parent.verify(false)?;
            root.verify(false)?;
            let mut children = Vec::new();
            for name in ["cache", "state", "runtime"] {
                children.push(
                    root.create_private_child(name)
                        .context("Create private editor storage child")?,
                );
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
                root.remove_all()
                    .context("Remove uninitialized editor storage")?;
                return Err(error);
            }
        };
        Ok(Self {
            storage: Some(Arc::new(Storage {
                parent,
                parent_lease,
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

    pub fn verify_lease(&self, lease: &ProxyEditorStorageLease) -> Result<()> {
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
        // Without POSIX delete semantics, Windows keeps a removed directory
        // until its last handle closes, which would leave the root non-empty.
        #[cfg(windows)]
        storage.children.clear();
        storage
            .root
            .remove_all_cloned()
            .context("Remove owned editor storage")?;
        self.storage.take();
        Ok(())
    }
}

impl ProxyEditorStorageLease {
    pub(crate) fn open_tailscale_identity(&self, identity: &str) -> Result<Dir> {
        self.verify()?;
        ensure!(
            identity.len() == 32 && identity.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Invalid private identity directory"
        );
        let state = self
            .0
            .children
            .iter()
            .find(|child| child.path == self.0.directories.state_dir)
            .context("Private state directory is unavailable")?;
        let directory = state.open_private_tailscale_identity(identity)?;
        self.verify()?;
        Ok(directory)
    }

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

    pub fn mark_failed(&self) {
        self.0.failed.store(true, Ordering::Release);
    }
}

#[cfg(all(unix, any(test, feature = "test-support")))]
pub mod fixtures {
    use super::*;
    use std::os::unix::fs::DirBuilderExt as _;

    /// Temporary runtime directories for storage tests.
    pub struct Fixture {
        pub parent: PathBuf,
        pub active: RuntimeDirectories,
    }

    impl Fixture {
        pub fn new() -> Self {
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

    impl Default for Fixture {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.parent).unwrap();
        }
    }
}

#[cfg(all(test, unix))]
pub(in crate::runtime) mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};

    pub(crate) use super::fixtures::Fixture;

    #[test]
    fn editor_temporary_namespace_keeps_children_private_and_retains_parent_ownership() {
        let fixture = Fixture::new();
        let base = fixture.parent.join("shared-base");
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        let foreign = base.join("unrelated.txt");
        std::fs::write(&foreign, "mock unrelated content").unwrap();
        assert!(ProxyEditorStorage::create(&base, &fixture.active).is_err());
        let mut namespace =
            ProxyEditorStorage::create_in_temporary_parent(&base, &fixture.active).unwrap();
        let parent = namespace.lease().unwrap();
        let root = parent
            .directories()
            .runtime_dir
            .parent()
            .unwrap()
            .to_path_buf();
        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let mut child = ProxyEditorStorage::create_child(parent, &fixture.active).unwrap();
        let held = child.lease().unwrap();
        for directory in [
            &held.directories().cache_dir,
            &held.directories().state_dir,
            &held.directories().runtime_dir,
        ] {
            assert_eq!(
                std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert!(
            namespace
                .cleanup()
                .unwrap_err()
                .to_string()
                .contains("still leased")
        );
        assert!(child.cleanup().is_err());
        drop(held);
        child.cleanup().unwrap();
        namespace.cleanup().unwrap();
        assert!(!root.exists());
        assert_eq!(
            std::fs::read_to_string(foreign).unwrap(),
            "mock unrelated content"
        );
        assert!(base.is_dir());
    }

    #[test]
    fn editor_temporary_namespace_rejects_replaced_shared_base() {
        let fixture = Fixture::new();
        let base = fixture.parent.join("shared-base");
        std::fs::create_dir(&base).unwrap();
        let mut namespace =
            ProxyEditorStorage::create_in_temporary_parent(&base, &fixture.active).unwrap();
        let lease = namespace.lease().unwrap();
        let original = fixture.parent.join("original-base");
        std::fs::rename(&base, &original).unwrap();
        std::fs::create_dir(&base).unwrap();
        std::fs::write(base.join("unrelated.txt"), "mock replacement").unwrap();
        assert!(lease.verify().is_err());
        drop(lease);
        assert!(namespace.cleanup().is_err());
        assert_eq!(
            std::fs::read_to_string(base.join("unrelated.txt")).unwrap(),
            "mock replacement"
        );
        assert!(std::fs::read_dir(original).unwrap().next().is_some());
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

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn editor_storage_creates_private_trees_and_removes_only_its_own() {
        let base = std::env::temp_dir().join(format!("se-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let active = RuntimeDirectories {
            cache_dir: base.join("active-cache"),
            state_dir: base.join("active-state"),
            runtime_dir: base.join("active-runtime"),
        };
        active.prepare().unwrap();
        let foreign = base.join("unrelated.txt");
        std::fs::write(&foreign, "mock unrelated content").unwrap();
        let mut namespace = ProxyEditorStorage::create_in_temporary_parent(&base, &active).unwrap();
        let parent = namespace.lease().unwrap();
        let root = parent
            .directories()
            .runtime_dir
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(windows::is_private(&parent.0.root.handle).unwrap());
        let mut child = ProxyEditorStorage::create_child(parent, &active).unwrap();
        let held = child.lease().unwrap();
        for directory in &held.0.children {
            assert!(windows::is_private(&directory.handle).unwrap());
        }
        std::fs::write(held.directories().state_dir.join("mock-state"), b"mock").unwrap();
        assert!(namespace.cleanup().is_err());
        assert!(child.cleanup().is_err());
        drop(held);
        child.cleanup().unwrap();
        namespace.cleanup().unwrap();
        assert!(!root.exists());
        assert_eq!(
            std::fs::read_to_string(&foreign).unwrap(),
            "mock unrelated content"
        );
        assert!(open_directory(&foreign).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
