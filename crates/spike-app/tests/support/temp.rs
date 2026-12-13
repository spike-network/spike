#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Isolated temporary directory cleaned up on drop.
pub struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    /// Creates a unique directory under `std::env::temp_dir()`.
    ///
    /// Keeps directory names compact so Unix domain sockets placed inside the
    /// directory stay comfortably below `SUN_LEN`.
    pub fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{:08x}-{id}",
            std::process::id(),
            rand::random::<u32>(),
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    /// Creates a unique directory under `/tmp` with `0700` permissions.
    #[cfg(unix)]
    pub fn new_in_tmp_0700(prefix: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!(
            "{prefix}-{}-{:08x}-{id}",
            std::process::id(),
            rand::random::<u32>(),
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.path.join(relative)
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.path.join("cache")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.path.join("state")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.path.join("runtime")
    }

    pub fn profile_path(&self) -> PathBuf {
        self.path.join("profile.conf")
    }

    pub fn write_file(&self, relative: impl AsRef<Path>, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, content).unwrap();
        path
    }

    pub fn write_profile(&self, content: impl AsRef<[u8]>) -> PathBuf {
        self.write_file("profile.conf", content)
    }
}

impl AsRef<Path> for TempRoot {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
